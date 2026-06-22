# Pre-Commit Security Scanning Guide

## Overview

The pre-commit security scanning system enforces security checks before every commit. It runs three security analyses on staged changes and blocks commits that exceed a configurable risk threshold.

## Components

### 1. **Pre-Commit Scan Script** (`scripts/pre_commit_scan.py`)

Main security scanning engine with integrated checks:

- Secret detection (API keys, tokens, credentials)
- Static analysis (dangerous Python patterns)
- Dependency risk analysis (vulnerable packages)

Risk scoring combines findings into a 0-100 score; commits exceeding the threshold are blocked.

### 2. **Hook Installation** (`scripts/setup_pre_commit_hooks.py`)

Automated setup script that:

- Verifies Git repository and Python environment
- Installs `.git/hooks/pre-commit` and `.git/hooks/commit-msg`
- Tests the installation
- Displays configuration summary

### 3. **Git Hooks**

- `.git/hooks/pre-commit`: Runs before commit is created; blocks risky commits
- `.git/hooks/commit-msg`: Placeholder for future commit message validation

## Quick Start

### Installation

```bash
# Activate virtual environment
.venv\Scripts\activate

# Run setup script with default threshold (50/100)
python scripts/setup_pre_commit_hooks.py

# Or with custom threshold
python scripts/setup_pre_commit_hooks.py --threshold 30
```

Expected output:

```
Pre-Commit Security Hooks Setup
================================================================================

1. Checking prerequisites...
   ✓ Git repository found
   ✓ All required Python modules found

2. Installing git hooks...
   ✓ Git hooks installed successfully in .git/hooks
     Pre-commit hook: .git/hooks/pre-commit
     Commit-msg hook: .git/hooks/commit-msg

   To skip hooks on a particular commit, use: git commit --no-verify

3. Testing installation...
   Test scan completed
   ✓ Test scan passed (no staged files)

Pre-Commit Security Hooks Setup Summary
================================================================================

✓ Repository: .
✓ Hooks directory: .git/hooks
✓ Pre-commit hook: .git/hooks/pre-commit
✓ Risk threshold: 50/100.0
...
```

### Normal Workflow

Once installed, hooks run automatically:

```bash
# Stage your changes
git add src/feature.py

# Commit (hook runs automatically)
git commit -m "Add new feature"

# Expected output (if all pass):
# ✓ Pre-Commit Security Scan Report
# Risk Score: 5.0/100.0
# Threshold: 50.0/100.0
# Status: ✓ PASS
```

## Risk Scoring

Risk scores are calculated from security findings:

| Finding Type           | Points | Max | Notes                               |
| ---------------------- | ------ | --- | ----------------------------------- |
| High-severity secret   | +30    | 60  | API keys, AWS keys, tokens          |
| Medium-severity secret | +15    | 30  | Passwords, generic tokens           |
| Dangerous function     | +25    | 50  | eval(), exec(), os.system(), etc.   |
| Dependency issue       | +20    | 20  | Vulnerable packages in requirements |

**Total Risk Score: 0-100**

### Thresholds by Use Case

- **Strict (20-30)**: Production environments, security-critical projects
- **Standard (50)**: General development, default setting
- **Lenient (70-80)**: Early development, experimental branches

## Configuration

### Set Risk Threshold

Option 1: Environment variable

```bash
export PRE_COMMIT_RISK_THRESHOLD=30
git commit -m "Your message"
```

Option 2: Setup parameter

```bash
python scripts/setup_pre_commit_hooks.py --threshold 30
```

Option 3: Command-line override

```bash
python scripts/pre_commit_scan.py --threshold 30
```

### Skip Specific Scans

For legitimate cases where you need to bypass specific checks:

```bash
# Skip all secret detection
export PRE_COMMIT_SKIP_SECRETS=1

# Skip static analysis
export PRE_COMMIT_SKIP_ANALYSIS=1

# Skip dependency checks
export PRE_COMMIT_SKIP_DEPENDENCIES=1

git commit -m "Your message"
```

### Skip Hooks Entirely (Use with Caution)

To bypass all hooks for a specific commit:

```bash
git commit --no-verify -m "Emergency fix"
```

**Note**: This should only be used for hotfixes or emergency situations. All bypassed commits should be reviewed and remediated afterward.

## Manual Execution

Run the scanner outside the commit hook:

```bash
# Default settings (threshold 50)
python scripts/pre_commit_scan.py

# Custom threshold
python scripts/pre_commit_scan.py --threshold 30

# Specific repository
python scripts/pre_commit_scan.py --repo-path /path/to/repo

# Skip specific scans
python scripts/pre_commit_scan.py --skip-secrets
python scripts/pre_commit_scan.py --skip-analysis
python scripts/pre_commit_scan.py --skip-dependencies
```

## Example Scan Output

When a commit is blocked:

```
======================================================================
Pre-Commit Security Scan Report
======================================================================

[SECRETS] Found 1 potential secrets:
  [HIGH] path/to/config.py:42 - GitHub personal access token (ghp_, gha_, gho_, ghu_, ghr_)

[ANALYSIS] Found 2 dangerous patterns:
  [HIGH] path/to/script.py:15 - Use of builtin 'eval' can lead to code execution vulnerabilities.
  [HIGH] path/to/utils.py:87 - Calling os.system() can execute shell commands and is a security risk.

[DEPENDENCIES] Found 1 dependency issues:
  requirements.txt: Risk score 25

----------------------------------------------------------------------
Overall Risk Score: 75.0/100.0
Threshold: 50.0/100.0
Status: ✗ FAIL
======================================================================

❌ Commit blocked: Security scan failed (exit code 1)
```

When a commit passes:

```
======================================================================
Pre-Commit Security Scan Report
======================================================================

[SECRETS] Found 0 potential secrets:

[ANALYSIS] Found 0 dangerous patterns:

[DEPENDENCIES] Found 0 dependency issues:

----------------------------------------------------------------------
Overall Risk Score: 0.0/100.0
Threshold: 50.0/100.0
Status: ✓ PASS
======================================================================
```

## Troubleshooting

### Issue: Hooks not running after installation

**Solution 1**: Verify hooks are executable

```bash
ls -l .git/hooks/pre-commit
# Should show: -rwxr-xr-x (755 permissions)
```

**Solution 2**: Reinstall hooks

```bash
python scripts/setup_pre_commit_hooks.py
```

**Solution 3**: Check Git version

```bash
git --version
# Should be 1.8.0 or later for hook support
```

### Issue: "Hook exists but is not executable"

**Solution**: Make hooks executable

```bash
chmod +x .git/hooks/pre-commit
chmod +x .git/hooks/commit-msg
```

### Issue: Python module import errors during scan

**Solution**: Verify PYTHONPATH is set correctly

```bash
# Windows
set PYTHONPATH=src
python scripts/pre_commit_scan.py

# Linux/Mac
export PYTHONPATH=src
python scripts/pre_commit_scan.py
```

### Issue: False positives in secret detection

**Solution**: Review findings in scan output, then:

1. Use `--skip-secrets` flag if checking non-code files
2. Adjust patterns in `SecretDetectionService` if needed
3. Consider `.gitignore` for sensitive files

## Integration with CI/CD

### GitHub Actions

Add to `.github/workflows/security.yml`:

```yaml
name: Security Scan
on: [pull_request]

jobs:
  pre_commit_scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
        with:
          fetch-depth: 0

      - name: Set up Python
        uses: actions/setup-python@v2
        with:
          python-version: "3.11"

      - name: Install dependencies
        run: |
          pip install -r requirements.txt

      - name: Run pre-commit scan
        env:
          PYTHONPATH: src
          PRE_COMMIT_RISK_THRESHOLD: 30
        run: |
          python scripts/pre_commit_scan.py
```

### Local CI (before push)

```bash
#!/bin/bash
# .git/hooks/pre-push
set -e

PYTHONPATH=src
PRE_COMMIT_RISK_THRESHOLD=40

python scripts/pre_commit_scan.py

echo "✓ Pre-push security scan passed"
```

## Security Signals Used

The pre-commit scanner integrates with the ML pipeline security signals:

- **secret_detection_count**: High-risk secrets in current commit
- **dangerous_function_count**: Unsafe Python patterns
- **dependency_risk_score**: Vulnerability risk from dependencies
- **commit_behavior_risk_score**: Patterns in commit timing and volume

These signals feed into the trained ML model for repository risk prediction.

## Best Practices

1. **Run Setup Once**: Execute `setup_pre_commit_hooks.py` once per repository clone
2. **Keep Threshold Reasonable**: Balance security with development velocity
3. **Review Failed Scans**: Always fix genuine issues rather than skipping checks
4. **Update Patterns**: Keep secret and dangerous function patterns current
5. **Monitor False Positives**: Adjust thresholds or patterns based on team experience
6. **Use --no-verify Sparingly**: Reserve for true emergencies only
7. **Commit Remediation**: Add follow-up commits to fix security issues if needed

## Advanced Configuration

### Custom Patterns

To add or modify detection patterns, edit:

- `src/platform_core/services/security/secret_detection_service.py`: Secret patterns
- `src/platform_core/services/security/static_analysis_service.py`: Dangerous function patterns

### Dependency Analysis

Dependency risk uses:

- `src/platform_core/services/dependency_analysis_service.py`: Vulnerability database queries
- `requirements.txt` analysis with CVE matching

### ML Integration

Pre-commit signals are persisted and used in:

- `src/platform_core/services/ml/dataset_service.py`: Feature engineering
- `src/platform_core/services/ml/prediction_service.py`: Risk scoring

## Support & Debugging

Enable debug logging:

```bash
export LOG_LEVEL=DEBUG
python scripts/pre_commit_scan.py
```

Check hook execution:

```bash
# Manually invoke hook
bash .git/hooks/pre-commit

# With output
bash -x .git/hooks/pre-commit
```

Report issues or request pattern updates via team channels.

## References

- **Secret Detection**: See `SecretDetectionService` for pattern definitions
- **Static Analysis**: See `StaticAnalysisService` for dangerous function checks
- **Dependency Risk**: See `DependencyAnalysisService` for vulnerability matching
- **ML Features**: See `FEATURE_COLUMNS` in `src/platform_core/services/ml/constants.py`
- **Risk Scoring**: See `RepositoryMiningService._commit_behavior_risk_score()`
