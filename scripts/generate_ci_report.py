#!/usr/bin/env python
"""Generate a consolidated CI/CD security report from all analysis passes.

This script collects findings from:
- PreCommitScanService (staged file scanning)
- Repository security analysis (secrets, dangerous functions, dependencies)
- ML prediction (risk score and classification)

The report aggregates these signals and determines an overall risk level.

Usage:
    python scripts/generate_ci_report.py --output security-report.json
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from platform_core.core.logging import get_logger
from platform_core.db.session import SessionLocal
from platform_core.services.pre_commit_scan_service import PreCommitScanService
from platform_core.services.repository_mining_service import RepositoryMiningService
from platform_core.services.ml.prediction_service import PredictionService

logger = get_logger(__name__)


class CIReportGenerator:
    """Generate consolidated security reports for CI/CD pipelines."""

    def __init__(self, repo_path: Path = Path(".")) -> None:
        self.repo_path = Path(repo_path).resolve()
        self.db_session = SessionLocal()

    def generate_report(self, output_path: Path) -> Dict[str, Any]:
        """Generate a comprehensive security report and write to JSON file."""
        try:
            # Collect findings from pre-commit scan
            logger.info("Scanning staged files for pre-commit vulnerabilities")
            pre_commit_findings = self._scan_pre_commit()

            # Collect repository security metrics
            logger.info("Analyzing repository security metrics")
            repository_metrics = self._analyze_repository_security()

            # Run ML prediction on collected metrics
            logger.info("Running ML risk prediction")
            ml_prediction = self._run_ml_prediction(repository_metrics)

            # Consolidate all findings
            report = self._consolidate_report(
                pre_commit_findings=pre_commit_findings,
                repository_metrics=repository_metrics,
                ml_prediction=ml_prediction,
            )

            # Write report to file
            output_path = Path(output_path)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
            logger.info(f"Security report written to {output_path}")

            return report
        except Exception as exc:
            logger.error(f"Failed to generate security report: {exc}", exc_info=True)
            return self._error_report(str(exc))
        finally:
            self.db_session.close()

    def _scan_pre_commit(self) -> Dict[str, Any]:
        """Scan staged files using PreCommitScanService."""
        try:
            service = PreCommitScanService(repo_path=self.repo_path, db_session=self.db_session)
            report = service.scan_staged_files()
            return {
                "status": "success",
                "risk_score": report.get("risk_score", 0.0),
                "findings_count": len(report.get("findings", [])),
                "findings": report.get("findings", []),
                "allow_commit": report.get("allow_commit", True),
            }
        except Exception as exc:
            logger.warning(f"Pre-commit scan failed: {exc}")
            return {
                "status": "error",
                "error": str(exc),
                "findings_count": 0,
                "findings": [],
            }

    def _analyze_repository_security(self) -> Dict[str, Any]:
        """Analyze repository security using RepositoryMiningService."""
        try:
            from sqlalchemy import select

            from platform_core.models.repository import Repository

            # Try to find or create a repository record for the current repo
            repo = self.db_session.scalar(select(Repository).limit(1))
            if repo is None:
                logger.warning("No repository record found for analysis")
                return {
                    "status": "skipped",
                    "reason": "No repository record found",
                    "metrics": {},
                }

            mining_service = RepositoryMiningService(self.db_session)
            metrics = mining_service.analyze_repository(repo.id, self.repo_path)

            return {
                "status": "success",
                "repository_id": repo.id,
                "metrics": {
                    "secret_detection_count": metrics.get("secret_detection_count", 0),
                    "dangerous_function_count": metrics.get("dangerous_function_count", 0),
                    "dependency_risk_score": metrics.get("dependency_risk_score", 0.0),
                    "commit_behavior_risk_score": metrics.get("commit_behavior_risk_score", 0.0),
                },
            }
        except Exception as exc:
            logger.warning(f"Repository security analysis failed: {exc}")
            return {"status": "error", "error": str(exc), "metrics": {}}

    def _run_ml_prediction(self, repository_metrics: Dict[str, Any]) -> Dict[str, Any]:
        """Run ML prediction on repository metrics."""
        try:
            from sqlalchemy import select

            from platform_core.models.repository import Repository

            repo = self.db_session.scalar(select(Repository).limit(1))
            if repo is None or repository_metrics.get("status") != "success":
                return {
                    "status": "skipped",
                    "reason": "No valid repository or metrics",
                    "prediction": None,
                }

            prediction_service = PredictionService(self.db_session)
            prediction = prediction_service.predict_repository_risk(repo.id)

            return {
                "status": "success",
                "risk_score": prediction.get("risk_score", 0.0),
                "risk_classification": prediction.get("classification", "UNKNOWN"),
            }
        except Exception as exc:
            logger.warning(f"ML prediction failed: {exc}")
            return {"status": "error", "error": str(exc)}

    def _consolidate_report(
        self,
        pre_commit_findings: Dict[str, Any],
        repository_metrics: Dict[str, Any],
        ml_prediction: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Consolidate all findings into a single report."""
        # Calculate overall risk level
        risk_scores: List[float] = []

        # Pre-commit risk
        if pre_commit_findings.get("status") == "success":
            risk_scores.append(pre_commit_findings.get("risk_score", 0.0))

        # Repository security risk
        if repository_metrics.get("status") == "success":
            metrics = repository_metrics.get("metrics", {})
            if metrics.get("secret_detection_count", 0) > 0:
                risk_scores.append(30.0)
            if metrics.get("dangerous_function_count", 0) > 0:
                risk_scores.append(25.0)
            if metrics.get("dependency_risk_score", 0.0) > 20.0:
                risk_scores.append(20.0)

        # ML prediction risk
        if ml_prediction.get("status") == "success":
            risk_scores.append(ml_prediction.get("risk_score", 0.0))

        # Determine overall risk level
        overall_risk_score = max(risk_scores) if risk_scores else 0.0
        risk_level = self._risk_score_to_level(overall_risk_score)

        return {
            "timestamp": self._timestamp(),
            "repository_path": str(self.repo_path),
            "overall_risk_score": round(overall_risk_score, 2),
            "risk_level": risk_level,
            "pre_commit_scan": pre_commit_findings,
            "repository_analysis": repository_metrics,
            "ml_prediction": ml_prediction,
            "summary": {
                "pass": risk_level != "HIGH",
                "message": f"Security scan completed. Risk level: {risk_level}",
            },
        }

    @staticmethod
    def _risk_score_to_level(score: float) -> str:
        if score <= 33.0:
            return "LOW"
        if score <= 66.0:
            return "MEDIUM"
        return "HIGH"

    @staticmethod
    def _timestamp() -> str:
        from datetime import datetime

        return datetime.utcnow().isoformat() + "Z"

    @staticmethod
    def _error_report(error: str) -> Dict[str, Any]:
        return {
            "timestamp": CIReportGenerator._timestamp(),
            "status": "error",
            "error": error,
            "risk_level": "UNKNOWN",
            "summary": {"pass": False, "message": f"Report generation failed: {error}"},
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate CI/CD security report")
    parser.add_argument(
        "--repo-path",
        type=Path,
        default=Path("."),
        help="Repository path (default: current directory)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("security-report.json"),
        help="Output JSON file path (default: security-report.json)",
    )

    args = parser.parse_args()

    generator = CIReportGenerator(repo_path=args.repo_path)
    report = generator.generate_report(output_path=args.output)

    # Exit with status 1 if risk level is HIGH
    if report.get("risk_level") == "HIGH":
        sys.exit(1)

    sys.exit(0)
