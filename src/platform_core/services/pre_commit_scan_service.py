from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Union

from sqlalchemy.orm import Session

from platform_core.db.session import SessionLocal
from platform_core.services.dependency_analysis_service import DependencyAnalysisService
from platform_core.services.security.secret_detection_service import SecretDetectionService
from platform_core.services.security.static_analysis_service import StaticAnalysisService


@dataclass
class PreCommitFinding:
    category: str
    file: str
    line: Optional[int]
    severity: str
    description: str
    metadata: Dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "description": self.description,
            "metadata": self.metadata,
        }


def risk_level_from_score(score: float) -> str:
    if score <= 33.0:
        return "LOW"
    if score <= 66.0:
        return "MEDIUM"
    return "HIGH"


class PreCommitScanService:
    """Service responsible for scanning a list of pre-commit files."""

    DEPENDENCY_FILES = {
        "requirements.txt",
        "pyproject.toml",
        "poetry.lock",
        "Pipfile",
        "package.json",
        "package-lock.json",
        "yarn.lock",
    }

    def __init__(
        self,
        repo_path: Path = Path("."),
        threshold: float = 50.0,
        db_session: Optional[Session] = None,
        skip_secrets: bool = False,
        skip_analysis: bool = False,
        skip_dependencies: bool = False,
    ) -> None:
        self.repo_path = Path(repo_path)
        self.threshold = threshold
        self.skip_secrets = skip_secrets
        self.skip_analysis = skip_analysis
        self.skip_dependencies = skip_dependencies
        self.secret_service = SecretDetectionService()
        self.static_service = StaticAnalysisService()
        self.db_session = db_session
        self._owns_db_session = db_session is None

    def scan_files(self, files: Sequence[Union[str, Path]]) -> Dict[str, object]:
        """Scan a list of repository file paths and return a risk summary."""
        normalized_files = [self._normalize_path(file_path) for file_path in files]
        findings: List[PreCommitFinding] = []
        for path in normalized_files:
            if path is None or not path.exists():
                continue
            findings.extend(self._scan_file(path))

        risk_score = self.calculate_risk_score(findings)
        recommendations = self.generate_recommendations(findings, risk_score)
        return {
            "risk_score": risk_score,
            "risk_level": risk_level_from_score(risk_score),
            "findings": [finding.to_dict() for finding in findings],
            "allow_commit": risk_score <= self.threshold,
            "recommendations": recommendations,
        }

    def scan_staged_files(self) -> Dict[str, object]:
        """Scan files staged for commit according to git index."""
        staged_paths = self._collect_staged_paths()
        return self.scan_files(staged_paths)

    def _collect_staged_paths(self) -> List[Path]:
        try:
            result = subprocess.run(
                ["git", "diff", "--cached", "--name-only"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                return []
            return [Path(line.strip()) for line in result.stdout.splitlines() if line.strip()]
        except Exception:
            return []

    def _normalize_path(self, path: Union[str, Path]) -> Optional[Path]:
        path_obj = Path(path)
        if not path_obj.is_absolute():
            path_obj = self.repo_path / path_obj
        try:
            return path_obj.resolve()
        except Exception:
            return None

    def _scan_file(self, path: Path) -> List[PreCommitFinding]:
        findings: List[PreCommitFinding] = []
        if not self.skip_secrets:
            findings.extend(self._scan_secrets(path))
        if not self.skip_analysis and path.suffix == ".py":
            findings.extend(self._scan_static_analysis(path))
        if not self.skip_dependencies and path.name in self.DEPENDENCY_FILES:
            dependency_finding = self._scan_dependency_file(path)
            if dependency_finding is not None:
                findings.append(dependency_finding)
        return findings

    def calculate_risk_score(self, findings: List[PreCommitFinding]) -> float:
        """Calculate an overall risk score from collected findings."""
        score = 0.0

        high_secrets = sum(1 for finding in findings if finding.category == "secret" and finding.severity == "high")
        medium_secrets = sum(1 for finding in findings if finding.category == "secret" and finding.severity == "medium")
        static_issues = sum(1 for finding in findings if finding.category == "static_analysis")
        dependency_issues = sum(1 for finding in findings if finding.category == "dependency")

        score += min(high_secrets * 30.0, 60.0)
        score += min(medium_secrets * 15.0, 30.0)
        score += min(static_issues * 25.0, 50.0)
        score += min(dependency_issues * 20.0, 20.0)

        return min(score, 100.0)

    def generate_recommendations(self, findings: List[PreCommitFinding], risk_score: float) -> List[str]:
        recommendations: List[str] = []
        if not findings:
            recommendations.append("No immediate security findings were detected in staged files.")
            return recommendations

        for finding in findings:
            if finding.category == "secret":
                recommendations.append(
                    f"Remove or rotate the secret in {finding.file}:{finding.line} and avoid committing credentials to source control."
                )
            elif finding.category == "static_analysis":
                recommendations.append(
                    f"Review the risky code in {finding.file}:{finding.line}: {finding.description}. Consider safer alternatives or sanitizing inputs."
                )
            elif finding.category == "dependency":
                recommendations.append(
                    f"Review dependency risk in {finding.file}. Update or remove packages with high vulnerability scores."
                )

        if risk_score > self.threshold:
            recommendations.append(
                f"Commit is blocked because risk score {risk_score} exceeds threshold {self.threshold}. Fix findings before retrying."
            )
        else:
            recommendations.append(
                f"Commit is allowed because risk score {risk_score} is below threshold {self.threshold}."
            )

        # Deduplicate while preserving order
        seen: set[str] = set()
        unique_recommendations: List[str] = []
        for recommendation in recommendations:
            if recommendation not in seen:
                seen.add(recommendation)
                unique_recommendations.append(recommendation)
        return unique_recommendations

    def export_json_report(self, report: Dict[str, object], output_path: Path) -> None:
        """Write the scan report to a JSON file."""
        output_path = output_path if output_path.is_absolute() else self.repo_path / output_path
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def _scan_secrets(self, path: Path) -> List[PreCommitFinding]:
        findings: List[PreCommitFinding] = []
        try:
            for item in self.secret_service.scan_file(path):
                findings.append(
                    PreCommitFinding(
                        category="secret",
                        file=str(path),
                        line=item.line,
                        severity=item.severity,
                        description=item.issue,
                        metadata={"pattern": item.issue},
                    )
                )
        except Exception:
            pass
        return findings

    def _scan_static_analysis(self, path: Path) -> List[PreCommitFinding]:
        findings: List[PreCommitFinding] = []
        try:
            for item in self.static_service.scan_file(path):
                findings.append(
                    PreCommitFinding(
                        category="static_analysis",
                        file=str(path),
                        line=item.line,
                        severity=item.risk_level.lower(),
                        description=item.explanation,
                        metadata={"pattern": item.explanation},
                    )
                )
        except Exception:
            pass
        return findings

    def _scan_dependency_file(self, path: Path) -> Optional[PreCommitFinding]:
        if path.name != "requirements.txt":
            return None

        if self.db_session is None:
            self.db_session = SessionLocal()
            self._owns_db_session = True

        try:
            report = DependencyAnalysisService(self.db_session).analyze_requirements_file(path)
            overall_risk = float(report.get("overall_dependency_risk", 0.0))
            if overall_risk <= 0.0:
                return None
            return PreCommitFinding(
                category="dependency",
                file=str(path),
                line=None,
                severity="medium",
                description="Dependency file has an elevated risk score.",
                metadata={
                    "overall_dependency_risk": overall_risk,
                    "high_risk_dependencies": report.get("high_risk_dependencies", 0),
                },
            )
        except Exception:
            return None
        finally:
            if self._owns_db_session and self.db_session is not None:
                self.db_session.close()
                self.db_session = None
