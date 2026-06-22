# Pre-Commit Security Scanning: Quick Reference

## Installation (One-Time)

```bash
cd PCSI
.venv\Scripts\activate
set PYTHONPATH=src

# Install hooks with default settings
python scripts/setup_pre_commit_hooks.py

# Or with custom threshold (0-100)
python scripts/setup_pre_commit_hooks.py --threshold 30
```

**Expected output:**

```
✓ Git repository found
✓ All required Python modules found
✓ Git hooks installed successfully in .git\hooks
✓ Setup complete!
```

## Normal Workflow

```bash
# Stage changes
git add .

# Commit (hooks run automatically)
git commit -m "Your message"

# If risk score ≤ threshold: ✓ PASS, commit succeeds
# If risk score > threshold: ✗ FAIL, commit blocked
```

## Configuration

### Risk Threshold

```bash
# Option 1: Environment variable
set PRE_COMMIT_RISK_THRESHOLD=30
git commit -m "message"

# Option 2: Setup time
python scripts/setup_pre_commit_hooks.py --threshold 30

# Option 3: Manual scan
python scripts/pre_commit_scan.py --threshold 30
```

### Skip Specific Checks

```bash
# Skip secret detection
set PRE_COMMIT_SKIP_SECRETS=1

# Skip static analysis
set PRE_COMMIT_SKIP_ANALYSIS=1

# Skip dependency checks
set PRE_COMMIT_SKIP_DEPENDENCIES=1
```

### Bypass Hooks (Emergency Only)

```bash
git commit --no-verify -m "Hotfix message"
# Use sparingly - follow up with remediation
```

## Manual Scanning

```bash
# Default (threshold 50)
python scripts/pre_commit_scan.py

# Custom threshold
python scripts/pre_commit_scan.py --threshold 30

# Specific repository
python scripts/pre_commit_scan.py --repo-path C:\path\to\repo

# Skip checks
python scripts/pre_commit_scan.py --skip-secrets
```

## Risk Scoring

**Scoring Breakdown:**

- High-severity secrets: +30 pts each (max 60)
- Medium-severity secrets: +15 pts each (max 30)
- Dangerous functions: +25 pts each (max 50)
- Dependency issues: +20 pts (max 20)
- **Total: 0-100**

**Thresholds:**

- ≤20: Strict (production)
- 50: Standard (default)
- ≥70: Lenient (experimental)

## Checks Performed

### 1. Secret Detection

Scans for:

- AWS keys (AKIA format, key ID, secret)
- GitHub tokens (ghp*, gha*, gho*, ghu*, ghr\_)
- API keys and generic tokens
- JWT-like strings
- Hardcoded passwords
- Private key blocks (RSA, DSA, EC, OpenSSH)

### 2. Static Analysis (Python)

Detects:

- `eval()` and `exec()` calls
- `os.system()` execution
- `subprocess` calls (Popen, call, run, etc.)
- `pickle.load()` and `pickle.loads()`

### 3. Dependency Analysis

Checks:

- `requirements.txt` for vulnerable packages
- Matches against CVE database
- Aggregates risk score

## Example Outputs

### Pass

```
Risk Score: 5.0/100.0
Threshold: 50.0/100.0
Status: ✓ PASS
```

### Fail

```
[SECRETS] Found 1 potential secrets:
  [HIGH] config.py:42 - GitHub token

[ANALYSIS] Found 2 dangerous patterns:
  [HIGH] utils.py:15 - eval()
  [HIGH] utils.py:87 - os.system()

Risk Score: 75.0/100.0
Threshold: 50.0/100.0
Status: ✗ FAIL
```

## Troubleshooting

| Problem             | Solution                                          |
| ------------------- | ------------------------------------------------- |
| Hooks not running   | Verify executable: `ls -la .git/hooks/pre-commit` |
| Module import error | Set PYTHONPATH: `set PYTHONPATH=src`              |
| False positives     | Use `--skip-secrets` or adjust threshold          |
| Need to bypass      | Use `git commit --no-verify` (emergency only)     |
| Reinstall hooks     | Run `setup_pre_commit_hooks.py` again             |

## Exit Codes

| Code | Meaning                          |
| ---- | -------------------------------- |
| 0    | Success (risk within threshold)  |
| 1    | Failed (risk exceeds threshold)  |
| 2    | Error (config/environment issue) |

## Files

| File                                | Purpose                         |
| ----------------------------------- | ------------------------------- |
| `scripts/pre_commit_scan.py`        | Main scanner engine             |
| `scripts/setup_pre_commit_hooks.py` | Setup wizard (one-time)         |
| `.git/hooks/pre-commit`             | Git hook (installed)            |
| `.git/hooks/commit-msg`             | Commit message hook (installed) |
| `PRE_COMMIT_GUIDE.md`               | Full documentation              |
| `PRE_COMMIT_IMPLEMENTATION.md`      | Technical summary               |

## Next Steps

1. **Install** (one-time):

   ```bash
   python scripts/setup_pre_commit_hooks.py
   ```

2. **Verify**:

   ```bash
   python scripts/pre_commit_scan.py --repo-path .
   ```

3. **Configure** (optional):

   ```bash
   set PRE_COMMIT_RISK_THRESHOLD=30
   ```

4. **Commit** (hooks run automatically):
   ```bash
   git add .
   git commit -m "Your message"
   ```

## Documentation

- **User Guide**: `PRE_COMMIT_GUIDE.md` - Complete walkthrough and examples
- **Implementation**: `PRE_COMMIT_IMPLEMENTATION.md` - Technical architecture
- **This Quick Ref**: `PRE_COMMIT_QUICKREF.md` - At-a-glance reference

---

**Ready to use! Install once, then hooks run automatically on every commit.**
