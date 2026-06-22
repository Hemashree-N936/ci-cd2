#!/usr/bin/env python
"""Pre-commit security scan script.

This script is run by Git hooks (pre-commit and commit-msg) to validate
incoming commits against security thresholds. It:

1. Runs secret detection on staged files
2. Runs static analysis on Python files
3. Analyzes dependency risk for modified dependency files
4. Calculates commit risk score from aggregated findings
5. Blocks commit if risk score exceeds configured threshold

Usage:
    python scripts/pre_commit_scan.py [--threshold 50] [--repo-path .]
    
    Integrates into .git/hooks/pre-commit and .git/hooks/commit-msg
    to run automatically on commit.

Exit codes:
    0: Scan passed (risk score within threshold)
    1: Scan failed (risk score exceeds threshold)
    2: Error (configuration or environment issue)
"""

import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from platform_core.core.logging import get_logger
from platform_core.services.pre_commit_scan_service import PreCommitScanService

logger = get_logger(__name__)


class PreCommitScanner:
    """Pre-commit security scanner that validates commits against risk thresholds."""

    def __init__(
        self,
        repo_path: Path = Path("."),
        risk_threshold: float = 50.0,
        skip_secrets: bool = False,
        skip_analysis: bool = False,
        skip_dependencies: bool = False,
    ) -> None:
        """
        Initialize the pre-commit scanner.

        Args:
            repo_path: Path to repository root.
            risk_threshold: Risk score threshold (0-100). Commits exceeding this are blocked.
            skip_secrets: Skip secret detection scan.
            skip_analysis: Skip static analysis scan.
            skip_dependencies: Skip dependency risk scan.
        """
        self.repo_path = Path(repo_path)
        self.risk_threshold = risk_threshold
        self.skip_secrets = skip_secrets
        self.skip_analysis = skip_analysis
        self.skip_dependencies = skip_dependencies
        self.service = PreCommitScanService(
            repo_path=self.repo_path,
            threshold=self.risk_threshold,
            skip_secrets=self.skip_secrets,
            skip_analysis=self.skip_analysis,
            skip_dependencies=self.skip_dependencies,
        )

    def print_report(self, report: Dict[str, object]) -> None:
        """Print a human-readable scan report."""
        print("\n" + "=" * 70)
        print("Pre-Commit Security Scan Report")
        print("=" * 70)

        findings = report.get("findings", [])
        if not findings:
            print("\nNo security findings were detected in staged files.")
        else:
            secrets = [f for f in findings if f.get("category") == "secret"]
            static = [f for f in findings if f.get("category") == "static_analysis"]
            dependency = [f for f in findings if f.get("category") == "dependency"]

            if secrets:
                print(f"\n[SECRETS] Found {len(secrets)} potential secrets:")
                for finding in secrets:
                    print(
                        f"  [{finding.get('severity', 'unknown').upper()}] {finding.get('file')}:{finding.get('line')} - {finding.get('description')}"
                    )

            if static:
                print(f"\n[ANALYSIS] Found {len(static)} risky static analysis items:")
                for finding in static:
                    print(
                        f"  [{finding.get('severity', 'unknown').upper()}] {finding.get('file')}:{finding.get('line')} - {finding.get('description')}"
                    )

            if dependency:
                print(f"\n[DEPENDENCIES] Found {len(dependency)} dependency issues:")
                for finding in dependency:
                    print(f"  {finding.get('file')}: {finding.get('description')}")
                    metadata = finding.get("metadata", {})
                    if metadata.get("overall_dependency_risk") is not None:
                        print(f"    Risk score: {metadata['overall_dependency_risk']}")
                    if metadata.get("high_risk_dependencies"):
                        print(f"    High-risk dependencies: {metadata['high_risk_dependencies']}")

        print("\n" + "-" * 70)
        print(f"Overall Risk Score: {report.get('risk_score', 0.0):.1f}/100.0")
        print(f"Risk Level: {report.get('risk_level', 'UNKNOWN')}")
        print(f"Threshold: {self.risk_threshold:.1f}/100.0")
        print(f"Allow Commit: {'YES' if report.get('allow_commit') else 'NO'}")

        if report.get("recommendations"):
            print("\nRecommendations:")
            for recommendation in report["recommendations"]:
                print(f"  - {recommendation}")

        print("=" * 70 + "\n")

    def run(self, output_json: Optional[Path] = None, quiet: bool = False) -> int:
        """Run the complete pre-commit scan and optionally export JSON."""
        try:
            logger.info("Starting pre-commit security scan", extra={"repo": str(self.repo_path)})
            report = self.service.scan_staged_files()
            if output_json is not None:
                self.service.export_json_report(report, output_json)
            if not quiet:
                self.print_report(report)
            return 0 if report["allow_commit"] else 1
        except Exception as exc:
            logger.error(f"Fatal error during pre-commit scan: {exc}", exc_info=True)
            return 2


def install_git_hooks(repo_path: Path = Path(".")) -> int:
    """
    Install pre-commit and commit-msg hooks into .git/hooks.

    Returns:
        0 on success, non-zero on error.
    """
    repo_path = Path(repo_path)
    git_dir = repo_path / ".git"
    hooks_dir = git_dir / "hooks"

    if not hooks_dir.exists():
        logger.error(f"Git hooks directory not found: {hooks_dir}")
        return 1

    # Pre-commit hook script
    pre_commit_hook = hooks_dir / "pre-commit"
    pre_commit_content = f"""#!/bin/bash
# Pre-commit hook: run security scan before allowing commit

REPO_PATH="{repo_path}"
RISK_THRESHOLD={{RISK_THRESHOLD:-50}}

cd "$REPO_PATH"
python scripts/pre_commit_scan.py --threshold "$RISK_THRESHOLD" --repo-path "$REPO_PATH"
EXIT_CODE=$?

if [ $EXIT_CODE -ne 0 ]; then
    echo "❌ Commit blocked: Security scan failed (exit code $EXIT_CODE)"
    exit $EXIT_CODE
fi

exit 0
"""

    try:
        pre_commit_hook.write_text(pre_commit_content, encoding="utf-8")
        pre_commit_hook.chmod(0o755)
        logger.info(f"Installed pre-commit hook: {pre_commit_hook}")
    except Exception as exc:
        logger.error(f"Failed to install pre-commit hook: {exc}")
        return 1

    # Commit-msg hook script (optional, for commit message validation)
    commit_msg_hook = hooks_dir / "commit-msg"
    commit_msg_content = f"""#!/bin/bash
# Commit-msg hook: optional validation of commit message

# For now, this is a placeholder for future commit message validation
# (e.g., enforcing commit message format, linking to issues, etc.)

exit 0
"""

    try:
        commit_msg_hook.write_text(commit_msg_content, encoding="utf-8")
        commit_msg_hook.chmod(0o755)
        logger.info(f"Installed commit-msg hook: {commit_msg_hook}")
    except Exception as exc:
        logger.error(f"Failed to install commit-msg hook: {exc}")
        return 1

    print(f"\n[OK] Git hooks installed successfully in {hooks_dir}")
    print(f"  Pre-commit hook: {pre_commit_hook}")
    print(f"  Commit-msg hook: {commit_msg_hook}")
    print(f"\nTo skip hooks on a particular commit, use: git commit --no-verify")
    return 0


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Pre-commit security scan for repository",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    # Run scan with default threshold (50)
    python scripts/pre_commit_scan.py

    # Run scan with custom threshold
    python scripts/pre_commit_scan.py --threshold 30

    # Install git hooks
    python scripts/pre_commit_scan.py --install-hooks

    # Run scan on specific repository path
    python scripts/pre_commit_scan.py --repo-path /path/to/repo
        """,
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=float(os.getenv("PRE_COMMIT_RISK_THRESHOLD", "50")),
        help="Risk score threshold (0-100, default: 50 or $PRE_COMMIT_RISK_THRESHOLD)",
    )
    parser.add_argument(
        "--repo-path",
        type=Path,
        default=Path("."),
        help="Repository path (default: current directory)",
    )
    parser.add_argument(
        "--install-hooks",
        action="store_true",
        help="Install pre-commit and commit-msg hooks into .git/hooks",
    )
    parser.add_argument(
        "--skip-secrets",
        action="store_true",
        help="Skip secret detection scan",
    )
    parser.add_argument(
        "--skip-analysis",
        action="store_true",
        help="Skip static analysis scan",
    )
    parser.add_argument(
        "--skip-dependencies",
        action="store_true",
        help="Skip dependency risk scan",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Write scan results to a JSON file",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress console output except for errors",
    )

    args = parser.parse_args()

    if args.install_hooks:
        sys.exit(install_git_hooks(args.repo_path))

    scanner = PreCommitScanner(
        repo_path=args.repo_path,
        risk_threshold=args.threshold,
        skip_secrets=args.skip_secrets,
        skip_analysis=args.skip_analysis,
        skip_dependencies=args.skip_dependencies,
    )
    sys.exit(scanner.run(output_json=args.output_json, quiet=args.quiet))
