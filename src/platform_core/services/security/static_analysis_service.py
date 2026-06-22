"""Static code analysis for dangerous Python patterns using AST.

Detects usages of:
- eval()
- exec()
- os.system()
- subprocess.call()
- pickle.loads()

Returns findings as dicts with keys: `file`, `line`, `risk_level`, `explanation`.

The implementation uses `ast` to parse Python files and a resolver for imports to
handle aliasing (e.g., `from pickle import loads as ld`). It's conservative
and intended for CI or pre-commit scans.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from platform_core.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class StaticFinding:
    file: str
    line: int
    risk_level: str
    explanation: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "risk_level": self.risk_level,
            "explanation": self.explanation,
        }


class _DangerVisitor(ast.NodeVisitor):
    def __init__(self, filename: str) -> None:
        super().__init__()
        self.filename = filename
        # mapping from local name -> fully qualified module or module.member
        self.imports: Dict[str, str] = {}
        self.findings: List[StaticFinding] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name
            # import os as os_alias -> map os_alias -> os
            self.imports[name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            # from pickle import loads as ld -> map ld -> pickle.loads
            self.imports[local] = f"{module}.{alias.name}" if module else alias.name
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        full_name = self._resolve_call_name(node.func)
        if full_name:
            self._check_danger(node, full_name)
        self.generic_visit(node)

    def _resolve_call_name(self, func: ast.AST) -> Optional[str]:
        # Returns a dotted name for the call target when possible.
        if isinstance(func, ast.Name):
            name = func.id
            # If it's an imported symbol mapped to qualified name, return that
            mapped = self.imports.get(name)
            if mapped:
                return mapped
            return name
        if isinstance(func, ast.Attribute):
            parts: List[str] = []
            cur: Optional[ast.AST] = func
            # walk attribute chain
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            parts = list(reversed(parts))
            # resolve the base name via imports mapping
            if parts:
                base = parts[0]
                mapped = self.imports.get(base)
                if mapped:
                    # if mapped is a module (e.g. 'pickle') then replace base
                    # with mapped and append the rest: pickle.loads
                    mapped_parts = mapped.split(".")
                    resolved = list(mapped_parts + parts[1:])
                    return ".".join(resolved)
                return ".".join(parts)
        return None

    def _check_danger(self, node: ast.Call, full_name: str) -> None:
        line = getattr(node, "lineno", 0)
        # Normalize common cases
        normalized = full_name.lower()
        # Exact builtins
        if normalized in ("eval", "exec") or full_name in ("eval", "exec"):
            self.findings.append(
                StaticFinding(
                    file=self.filename,
                    line=line,
                    risk_level="high",
                    explanation=f"Use of builtin '{full_name}' can lead to code execution vulnerabilities.",
                )
            )
            return

        # os.system
        if normalized == "os.system" or full_name == "os.system":
            self.findings.append(
                StaticFinding(
                    file=self.filename,
                    line=line,
                    risk_level="high",
                    explanation="Calling os.system() can execute shell commands and is a security risk.",
                )
            )
            return

        # subprocess.call or subprocess.Popen etc.
        if normalized.startswith("subprocess."):
            member = normalized.split(".", 1)[1]
            if member in ("call", "Popen", "run", "check_call", "check_output"):
                self.findings.append(
                    StaticFinding(
                        file=self.filename,
                        line=line,
                        risk_level="high",
                        explanation=(
                            f"Calling subprocess.{member} can execute external commands; validate inputs and use safer APIs."
                        ),
                    )
                )
                return

        # pickle.loads or pickle.load
        if normalized in ("pickle.loads", "pickle.load"):
            self.findings.append(
                StaticFinding(
                    file=self.filename,
                    line=line,
                    risk_level="high",
                    explanation=(
                        "Deserializing untrusted data with pickle.load(s) can lead to remote code execution."
                    ),
                )
            )
            return


class StaticAnalysisService:
    """Service to run AST-based static checks for dangerous patterns."""

    def __init__(self) -> None:
        # file suffixes to consider
        self.suffixes = {".py"}
        # directories to skip
        self.skip_dirs = {".git", "venv", "__pycache__"}

    def scan_path(self, path: Path) -> List[Dict[str, object]]:
        findings: List[StaticFinding] = []
        path = Path(path)
        if path.is_file():
            findings.extend(self.scan_file(path))
            return [f.to_dict() for f in findings]

        for file_path in path.rglob("*"):
            if any(part in self.skip_dirs for part in file_path.parts):
                continue
            if file_path.is_file() and file_path.suffix in self.suffixes:
                try:
                    findings.extend(self.scan_file(file_path))
                except Exception as exc:  # pragma: no cover - defensive
                    logger.debug("failed to scan file", extra={"file": str(file_path), "error": str(exc)})
        return [f.to_dict() for f in findings]

    def scan_file(self, file_path: Path) -> List[StaticFinding]:
        try:
            source = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("failed to read file", extra={"file": str(file_path), "error": str(exc)})
            return []

        try:
            tree = ast.parse(source, filename=str(file_path))
        except SyntaxError:
            # skip files with syntax errors
            return []

        visitor = _DangerVisitor(str(file_path))
        visitor.visit(tree)
        return visitor.findings


# simple command-line runner
if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Run static analysis for dangerous Python patterns")
    parser.add_argument("path", help="Path to file or directory to scan")
    parser.add_argument("--output", help="Optional JSON output file")
    args = parser.parse_args()

    scanner = StaticAnalysisService()
    results = scanner.scan_path(Path(args.path))
    if args.output:
        Path(args.output).write_text(json.dumps(results, indent=2), encoding="utf-8")
    else:
        print(json.dumps(results, indent=2))
