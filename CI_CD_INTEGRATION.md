# CI/CD Integration - Phase 4

## Overview

The CI/CD Integration phase implements automated security scanning and ML-powered risk prediction for every push and pull request.

## Workflow Architecture

### Workflow: `security-pipeline.yml`

The GitHub Actions workflow (`/.github/workflows/security-pipeline.yml`) automates the following steps:

1. **Checkout**: Clone repository
2. **Setup**: Install Python 3.10 and dependencies
3. **Unit Tests**: Run pytest suite
4. **ML Training**: Train or update ML model (non-blocking)
5. **Repository Analysis**: Analyze security metrics (non-blocking)
6. **ML Prediction**: Predict repository risk score (non-blocking)
7. **Report Generation**: Consolidate findings and determine risk level
8. **Artifact Upload**: Store security report as workflow artifact
9. **Status Check**: Fail workflow if risk level is HIGH

### Triggers

The workflow runs automatically on:

- Push to `main` or `develop`
- Pull request to `main` or `develop`

### Exit Codes

- **0**: Workflow succeeded (risk level is LOW or MEDIUM)
- **1**: Workflow failed (risk level is HIGH or error occurred)

## Report Format

The generated `security-report.json` contains:

```json
{
  "timestamp": "2026-06-22T10:30:45.123456Z",
  "repository_path": "/path/to/repo",
  "overall_risk_score": 45.5,
  "risk_level": "MEDIUM",
  "pre_commit_scan": {
    "status": "success",
    "risk_score": 30.0,
    "findings_count": 2,
    "findings": [
      {
        "category": "secret",
        "file": "config.py",
        "line": 10,
        "severity": "high",
        "description": "API key detected"
      }
    ],
    "allow_commit": false
  },
  "repository_analysis": {
    "status": "success",
    "repository_id": 1,
    "metrics": {
      "secret_detection_count": 1,
      "dangerous_function_count": 0,
      "dependency_risk_score": 15.0,
      "commit_behavior_risk_score": 10.0
    }
  },
  "ml_prediction": {
    "status": "success",
    "risk_score": 45.5,
    "risk_classification": "MEDIUM"
  },
  "summary": {
    "pass": true,
    "message": "Security scan completed. Risk level: MEDIUM"
  }
}
```

## Risk Level Determination

| Risk Level | Score Range | Interpretation     | Workflow Result |
| ---------- | ----------- | ------------------ | --------------- |
| LOW        | 0-33        | Safe to deploy     | ✓ Pass          |
| MEDIUM     | 34-66       | Review recommended | ✓ Pass          |
| HIGH       | 67-100      | Requires fixing    | ✗ Fail          |

## Analysis Components

### 1. Pre-Commit Scan

Scans staged files for:

- **Secrets**: API keys, tokens, credentials
- **Static Analysis**: eval(), exec(), dangerous patterns
- **Dependencies**: Vulnerable packages in requirements.txt

### 2. Repository Analysis

Computes security metrics:

- `secret_detection_count`: Total secrets found in repository
- `dangerous_function_count`: Count of risky function calls
- `dependency_risk_score`: Overall dependency vulnerability score
- `commit_behavior_risk_score`: Behavioral risk based on commit patterns

### 3. ML Prediction

Uses trained Random Forest model to predict repository risk:

- Input features: repository metrics (secrets, functions, dependencies, commit behavior)
- Output: risk_score (0-100) and classification (LOW/MEDIUM/HIGH)
- Model artifact: `artifacts/models/repository_risk_model_random_forest_*.joblib`

## Usage

### Running Locally

Generate a security report for your repository:

```bash
export PYTHONPATH=src:.
python scripts/generate_ci_report.py --output local-report.json
```

### Downloading Workflow Reports

After a workflow run completes:

1. Go to the GitHub Actions tab
2. Select the "Security Analysis Pipeline" workflow run
3. Scroll to "Artifacts"
4. Download `security-report` zip file

### Interpreting Reports

A typical workflow report indicates:

```
Risk Level: HIGH
→ Workflow will FAIL
→ Pull request merge will be BLOCKED
→ Fix identified issues and push again

Risk Level: MEDIUM
→ Workflow will PASS
→ Pull request can be merged (but review recommended)
→ Address findings in next iteration

Risk Level: LOW
→ Workflow will PASS
→ Pull request is safe to merge
→ No immediate security concerns
```

## Troubleshooting

### Workflow Fails on HIGH Risk Level

1. Review the security-report.json artifact
2. Check pre_commit_scan.findings for specific issues:
   - Remove exposed secrets
   - Replace dangerous function calls (eval → safer alternatives)
   - Update vulnerable dependencies
3. Push fixes to trigger new workflow run

### Tests Fail

1. Run `pytest` locally to identify failures
2. Ensure all dependencies are installed: `pip install -r requirements.txt`
3. Check Python version: Must be 3.10+

### Model Training Fails (Non-blocking)

1. This step runs non-blocking, so workflow continues
2. Check logs for missing dependencies
3. Ensure database is initialized: `python -c "from platform_core.db.init_db import init_db; init_db()"`

### ML Prediction Fails (Non-blocking)

1. Ensure model artifact exists in `artifacts/models/`
2. Check database has repository record
3. Run `python scripts/train_model.py` locally to regenerate model

## Best Practices

### For Pull Requests

- Use the security report as a code review tool
- Address all HIGH risk findings before merging
- Document exceptions if overriding risk assessment
- Keep security discussions in PR comments

### For Repositories

- Regularly update `requirements.txt` to patch vulnerabilities
- Use `scripts/setup_pre_commit_hooks.py` to run scans before committing
- Monitor dangerous function patterns (eval, exec, etc.)
- Rotate credentials exposed by scans

### For Maintainers

- Review workflow artifacts for patterns:
  - Repeated secret types → add rules to detection
  - Common dangerous functions → add linting
  - Persistent dependency issues → update policies
- Adjust risk threshold if needed (edit `.github/workflows/security-pipeline.yml`)

## Advanced Configuration

### Adjust Risk Threshold

To change when workflow fails, edit the risk level check in the workflow:

```yaml
- name: Check risk level
  if: always()
  run: |
    RISK_LEVEL=${{ steps.security-report.outputs.RISK_LEVEL }}
    # Change "HIGH" to "MEDIUM" to fail on medium risk too
    if [ "$RISK_LEVEL" = "HIGH" ]; then
      exit 1
    fi
```

### Add Additional Analysis

To integrate additional security tools:

1. Add a new step in the workflow
2. Generate findings in compatible format
3. Merge into `security-report.json` before final check

### Customize ML Model

Train with different features or algorithms:

```bash
export PYTHONPATH=src:.
# Edit scripts/train_model.py to use different model
python scripts/train_model.py
```

## Related Files

- Workflow: `.github/workflows/security-pipeline.yml`
- Report Generator: `scripts/generate_ci_report.py`
- Pre-Commit Service: `src/platform_core/services/pre_commit_scan_service.py`
- Repository Mining: `src/platform_core/services/repository_mining_service.py`
- ML Prediction: `src/platform_core/services/ml/prediction_service.py`
