"""Secret detection utilities.

Provides a small scanning service that finds likely secrets in text files using
regular expressions. Returns findings in a consistent JSON-serializable format:

{
    "file": "path/to/file",
    "line": 123,
    "severity": "high|medium|low",
    "issue": "Description of the issue",
}

The implementation is conservative (no remote calls) and intended to be
usable in CI scans or local analysis.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Pattern

from platform_core.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class Finding:
    file: str
    line: int
    severity: str
    issue: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "issue": self.issue,
        }


class SecretDetectionService:
    """Service to scan text files and detect likely secrets using regexes.

    Usage:
        scanner = SecretDetectionService()
        results = scanner.scan_path(Path("./myrepo"))

    The default patterns cover common API keys, AWS keys, GitHub tokens,
    hardcoded passwords and JWT-like secrets. Patterns are intentionally
    opinionated; adjust `self.patterns` when integrating into CI.
    """

    def __init__(self) -> None:
        # Patterns: tuple of (name, compiled_regex, severity, description)
        self.patterns: List[tuple[str, Pattern[str], str, str]] = [
            (
                "AWS Access Key ID",
                re.compile(r"(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*([A-Z0-9]{16,20})"),
                "high",
                "AWS Access Key ID",
            ),
            (
                "AWS Secret Access Key",
                re.compile(r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*([A-Za-z0-9/+=]{40})"),
                "high",
                "AWS Secret Access Key",
            ),
            (
                "AWS-like Secret (env)",
                re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{20,40})['\"]?"),
                "high",
                "AWS secret-style token",
            ),
            (
                "GitHub Personal Access Token",
                re.compile(r"gh[pousr]?_[0-9A-Za-z_]{36,255}"),
                "high",
                "GitHub personal access token (ghp_, gha_, gho_, ghu_, ghr_)",
            ),
            (
                "Generic API Key",
                re.compile(r"(?i)(?:api[_-]?key|apikey|api_token|secret)\s*[:=]\s*['\"]?([A-Za-z0-9\-\._]{16,64})['\"]?"),
                "high",
                "Generic API key or token assigned in code",
            ),
            (
                "JWT-like string",
                re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
                "high",
                "Likely JWT or token (base64 segments separated by dots)",
            ),
            (
                "Hardcoded password",
                re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"]?(.{6,128})['\"]?"),
                "medium",
                "Hardcoded password assignment",
            ),
            (
                "AWS Key Inlined",
                re.compile(r"AKIA[0-9A-Z]{16}"),
                "high",
                "AWS Access Key (AKIA...)",
            ),
            (
                "Private RSA/DSA/EC key start",
                re.compile(r"-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----"),
                "high",
                "Private key block detected",
            ),
        ]

        # file globs to skip scanning
        self.skip_dirs = {".git", "venv", "node_modules", "__pycache__"}
        self.text_file_suffixes = {
            ".py",
            ".js",
            ".ts",
            ".jsx",
            ".tsx",
            ".java",
            ".rb",
            ".go",
            ".sh",
            ".env",
            ".yml",
            ".yaml",
            ".json",
            ".ini",
            ".cfg",
            ".txt",
            ".md",
        }

    def scan_path(self, path: Path) -> List[Dict[str, object]]:
        """Scan a path (file or directory) and return list of findings as dicts."""
        findings: List[Finding] = []
        path = Path(path)
        if path.is_file():
            findings.extend(self.scan_file(path))
            return [f.to_dict() for f in findings]

        for file_path in path.rglob("*"):
            if any(part in self.skip_dirs for part in file_path.parts):
                continue
            if file_path.is_file() and self._is_text_file(file_path):
                try:
                    findings.extend(self.scan_file(file_path))
                except Exception as exc:  # pragma: no cover - defensive
                    logger.debug("skipping file due to read error", extra={"file": str(file_path), "error": str(exc)})
        return [f.to_dict() for f in findings]

    def scan_file(self, file_path: Path) -> List[Finding]:
        """Scan a single file and return list of Finding objects."""
        findings: List[Finding] = []
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("failed to read file", extra={"file": str(file_path), "error": str(exc)})
            return findings

        for i, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            for name, pattern, severity, description in self.patterns:
                for m in pattern.finditer(line):
                    # avoid reporting trivial short matches for generic patterns
                    match_text = m.group(1) if m.groups() else m.group(0)
                    if isinstance(match_text, str) and len(match_text) < 6:
                        continue
                    issue = f"{description}: {match_text}"
                    findings.append(Finding(file=str(file_path), line=i, severity=severity, issue=issue))
        return findings

    def _is_text_file(self, file_path: Path) -> bool:
        # Quick suffix-based heuristic; treat unknown suffixes as text if small
        if file_path.suffix.lower() in self.text_file_suffixes:
            return True
        try:
            size = file_path.stat().st_size
            if size == 0 or size > 1024 * 1024:  # skip >1MB by default
                return False
            # read a small portion to check for NUL bytes
            with file_path.open("rb") as fh:
                chunk = fh.read(4096)
                if b"\x00" in chunk:
                    return False
            return True
        except Exception:
            return False


# simple command-line runner
if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Scan repository for likely secrets")
    parser.add_argument("path", help="Path to file or directory to scan")
    parser.add_argument("--output", help="Optional JSON output file")
    args = parser.parse_args()

    scanner = SecretDetectionService()
    results = scanner.scan_path(Path(args.path))
    if args.output:
        Path(args.output).write_text(json.dumps(results, indent=2), encoding="utf-8")
    else:
        print(json.dumps(results, indent=2))
