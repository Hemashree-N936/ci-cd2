#!/usr/bin/env python
"""Setup script to install and configure pre-commit security hooks.

Usage:
    python scripts/setup_pre_commit_hooks.py [--threshold 50]
    
This script:
1. Installs .git/hooks/pre-commit and .git/hooks/commit-msg scripts
2. Makes them executable
3. Tests the installation
4. Provides configuration instructions

Configuration:
    Risk Threshold (0-100):
        - Default: 50
        - Set via: --threshold flag or PRE_COMMIT_RISK_THRESHOLD env var
        - Commits with risk score > threshold are blocked

Skip Specific Checks:
    Set environment variables to skip scans (useful for CI/CD):
        PRE_COMMIT_SKIP_SECRETS=1
        PRE_COMMIT_SKIP_ANALYSIS=1
        PRE_COMMIT_SKIP_DEPENDENCIES=1
"""

import json
import os
import subprocess
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from platform_core.core.logging import get_logger

logger = get_logger(__name__)


def check_git_repo(repo_path: Path) -> bool:
    """Check if path is a valid git repository."""
    git_dir = repo_path / ".git"
    if not git_dir.exists():
        logger.error(f"Not a git repository: {repo_path}")
        return False
    return True


def check_python_modules(repo_path: Path) -> bool:
    """Check if required Python modules are importable."""
    try:
        from platform_core.services.security.secret_detection_service import SecretDetectionService
        from platform_core.services.security.static_analysis_service import StaticAnalysisService
        from platform_core.services.dependency_analysis_service import DependencyAnalysisService

        logger.info("✓ All required Python modules found")
        return True
    except ImportError as e:
        logger.error(f"Missing required module: {e}")
        return False


def install_hooks(repo_path: Path, threshold: float = 50.0) -> bool:
    """Install git hooks and return success status."""
    try:
        # Use pre_commit_scan.py to install hooks
        result = subprocess.run(
            [
                sys.executable,
                str(repo_path / "scripts" / "pre_commit_scan.py"),
                "--install-hooks",
                "--repo-path",
                str(repo_path),
                "--threshold",
                str(threshold),
            ],
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            logger.error(f"Failed to install hooks: {result.stderr}")
            return False

        logger.info(result.stdout)
        return True
    except Exception as e:
        logger.error(f"Error installing hooks: {e}")
        return False


def test_scan(repo_path: Path) -> bool:
    """Test pre-commit scan on an empty commit set."""
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(repo_path / "scripts" / "pre_commit_scan.py"),
                "--repo-path",
                str(repo_path),
                "--threshold",
                "50",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )

        logger.info("Test scan completed")
        print(result.stdout)

        if result.returncode == 0:
            logger.info("✓ Test scan passed (no staged files)")
            return True
        elif result.returncode == 1:
            logger.warning("⚠ Test scan detected issues (expected if there are staged files)")
            return True
        else:
            logger.error(f"Test scan error: {result.stderr}")
            return False
    except subprocess.TimeoutExpired:
        logger.error("Test scan timed out")
        return False
    except Exception as e:
        logger.error(f"Error running test scan: {e}")
        return False


def print_summary(repo_path: Path, threshold: float = 50.0) -> None:
    """Print setup summary and next steps."""
    git_hooks_dir = repo_path / ".git" / "hooks"
    pre_commit_hook = git_hooks_dir / "pre-commit"

    print("\n" + "=" * 70)
    print("Pre-Commit Security Hooks Setup Summary")
    print("=" * 70)

    print(f"\n[OK] Repository: {repo_path}")
    print(f"[OK] Hooks directory: {git_hooks_dir}")
    print(f"[OK] Pre-commit hook: {pre_commit_hook}")
    print(f"[OK] Risk threshold: {threshold}/100.0")

    print("\n" + "-" * 70)
    print("Configuration")
    print("-" * 70)
    print(f"\nRisk Threshold (via environment variable):")
    print(f"  export PRE_COMMIT_RISK_THRESHOLD=50")

    print(f"\nSkip Specific Scans (via environment variables):")
    print(f"  export PRE_COMMIT_SKIP_SECRETS=1")
    print(f"  export PRE_COMMIT_SKIP_ANALYSIS=1")
    print(f"  export PRE_COMMIT_SKIP_DEPENDENCIES=1")

    print("\n" + "-" * 70)
    print("Usage")
    print("-" * 70)
    print("\nNormal git workflow (hooks run automatically):")
    print("  git add .")
    print("  git commit -m 'Your commit message'")

    print("\nSkip hooks for a specific commit (use with caution):")
    print("  git commit --no-verify -m 'Emergency fix'")

    print("\nManually run the scan:")
    print("  python scripts/pre_commit_scan.py")
    print("  python scripts/pre_commit_scan.py --threshold 30")

    print("\nRun specific scans only:")
    print("  python scripts/pre_commit_scan.py --skip-secrets")
    print("  python scripts/pre_commit_scan.py --skip-analysis")

    print("\n" + "-" * 70)
    print("Scan Details")
    print("-" * 70)
    print("\n1. Secret Detection: Scans for API keys, tokens, credentials")
    print("2. Static Analysis: Detects dangerous Python patterns (eval, exec, etc.)")
    print("3. Dependency Risk: Analyzes requirements.txt for vulnerable packages")

    print("\nRisk Scoring:")
    print("  - High-severity secrets: +30 points each (max 60)")
    print("  - Medium-severity secrets: +15 points each (max 30)")
    print("  - Dangerous functions: +25 points each (max 50)")
    print("  - Dependency issues: +20 points (max 20)")

    print("\n" + "=" * 70)


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Setup pre-commit security hooks",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    # Basic setup with default threshold (50)
    python scripts/setup_pre_commit_hooks.py

    # Setup with custom threshold
    python scripts/setup_pre_commit_hooks.py --threshold 30

    # Skip tests
    python scripts/setup_pre_commit_hooks.py --no-test
        """,
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=float(os.getenv("PRE_COMMIT_RISK_THRESHOLD", "50")),
        help="Risk score threshold (0-100, default: 50)",
    )
    parser.add_argument(
        "--no-test",
        action="store_true",
        help="Skip test scan after installation",
    )
    parser.add_argument(
        "--repo-path",
        type=Path,
        default=Path("."),
        help="Repository path (default: current directory)",
    )

    args = parser.parse_args()

    print("\n" + "=" * 70)
    print("Pre-Commit Security Hooks Setup")
    print("=" * 70 + "\n")

    # Check prerequisites
    print("1. Checking prerequisites...")
    if not check_git_repo(args.repo_path):
        sys.exit(1)
    print("   [OK] Git repository found")

    if not check_python_modules(args.repo_path):
        sys.exit(1)

    # Install hooks
    print("\n2. Installing git hooks...")
    if not install_hooks(args.repo_path, args.threshold):
        sys.exit(1)

    # Test hooks
    if not args.no_test:
        print("\n3. Testing installation...")
        if not test_scan(args.repo_path):
            logger.warning("Test scan had issues, but hooks are installed")

    # Print summary
    print_summary(args.repo_path, args.threshold)

    print("\n[OK] Setup complete!")
    sys.exit(0)


if __name__ == "__main__":
    main()
