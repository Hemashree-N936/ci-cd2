from datetime import datetime
from typing import Any, Dict, List, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from platform_core.models.commit import Commit
from platform_core.models.dependency import Dependency
from platform_core.models.engineered_metric import EngineeredMetric
from platform_core.models.repository import Repository
from platform_core.models.vulnerability import Vulnerability
from platform_core.services.ml.constants import FEATURE_COLUMNS


class FeatureEngineeringService:
    def __init__(self, db: Session) -> None:
        self.db = db
        self._vulnerability_package_index: Dict[str, List[Vulnerability]] = {}

    def build_repository_feature_matrix(self) -> List[Dict[str, float]]:
        repositories = list(self.db.scalars(select(Repository)).all())
        return [self.build_repository_features(repository.id) for repository in repositories]

    def build_repository_features(self, repository_id: int) -> Dict[str, float]:
        repository = self._load_repository(repository_id)
        features = self._initialize_feature_row()
        features["repository_id"] = float(repository_id)

        self._apply_engineered_metrics(features, repository_id)
        self._apply_commit_aggregates(features, repository_id)
        self._apply_vulnerability_features(features, repository_id)
        features["repository_age_days"] = self._repository_age_days(repository)
        features["health_score"] = self._health_score(features)
        features["dependency_update_frequency"] = self._dependency_update_frequency(features)
        return features

    def _load_repository(self, repository_id: int) -> Repository:
        repository = self.db.get(Repository, repository_id)
        if repository is None:
            raise ValueError("Repository {0} not found.".format(repository_id))
        return repository

    @staticmethod
    def _initialize_feature_row() -> Dict[str, float]:
        return {column: 0.0 for column in FEATURE_COLUMNS}

    def _apply_engineered_metrics(self, features: Dict[str, float], repository_id: int) -> None:
        metrics = self.db.scalars(
            select(EngineeredMetric).where(EngineeredMetric.repository_id == repository_id)
        ).all()
        for metric in metrics:
            if metric.metric_name in features:
                features[metric.metric_name] = float(metric.metric_value or 0)

    def _apply_commit_aggregates(self, features: Dict[str, float], repository_id: int) -> None:
        commit_aggregates = self.db.execute(
            select(
                func.count(Commit.id),
                func.avg(Commit.files_changed),
                func.avg(Commit.insertions),
                func.avg(Commit.deletions),
            ).where(Commit.repository_id == repository_id)
        ).one()
        features["commit_count"] = max(features["commit_count"], float(commit_aggregates[0] or 0))
        features["commit_files_changed_avg"] = float(commit_aggregates[1] or 0)
        features["commit_insertions_avg"] = float(commit_aggregates[2] or 0)
        features["commit_deletions_avg"] = float(commit_aggregates[3] or 0)

        dependency_count = self.db.scalar(
            select(func.count(Dependency.id)).where(Dependency.repository_id == repository_id)
        )
        features["dependency_count"] = float(dependency_count or 0)
        features["late_night_commit_ratio"] = max(features.get("late_night_commit_ratio", 0.0), 0.0)
        features["commit_burst_count"] = max(features.get("commit_burst_count", 0.0), 0.0)
        features["commit_burst_ratio"] = max(features.get("commit_burst_ratio", 0.0), 0.0)

    def _apply_vulnerability_features(self, features: Dict[str, float], repository_id: int) -> None:
        """Apply vulnerability features scoped to the repository's dependencies."""
        vulnerability_stats = self._get_repository_vulnerability_statistics(repository_id)
        features["known_vulnerability_count"] = float(vulnerability_stats["known_count"])
        features["high_vulnerability_count"] = float(vulnerability_stats["high_count"])
        features["medium_vulnerability_count"] = float(vulnerability_stats["medium_count"])
        features["critical_vulnerability_count"] = float(vulnerability_stats["critical_count"])
        features["average_cvss_score"] = float(vulnerability_stats["average_cvss"] or 0.0)

    def _get_repository_vulnerability_statistics(self, repository_id: int) -> Dict[str, Any]:
        """
        Compute vulnerability statistics scoped to a repository's dependencies.
        
        Returns counts of vulnerabilities matching the repository's declared dependencies,
        NOT a global count of all vulnerabilities.
        """
        # Get all dependencies for this repository
        dependencies = list(
            self.db.scalars(
                select(Dependency).where(Dependency.repository_id == repository_id)
            ).all()
        )
        
        if not dependencies:
            return {
                "known_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "critical_count": 0,
                "average_cvss": 0.0,
            }
        
        # Get all vulnerabilities and build package index if not cached
        if not self._vulnerability_package_index:
            self._build_vulnerability_package_index()
        
        # Collect all vulnerabilities matching this repository's dependencies
        matched_vulnerabilities: List[Vulnerability] = []
        for dependency in dependencies:
            package_vulnerabilities = self._find_vulnerabilities_for_package(dependency.package_name)
            matched_vulnerabilities.extend(package_vulnerabilities)
        
        # Remove duplicates (same CVE might match multiple packages)
        unique_cves = {v.cve_id for v in matched_vulnerabilities}
        unique_vulnerabilities = {v.cve_id: v for v in matched_vulnerabilities}
        
        # Count by severity
        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
        }
        cvss_scores: List[float] = []
        
        for vulnerability in unique_vulnerabilities.values():
            severity = vulnerability.severity or "UNKNOWN"
            if severity in severity_counts:
                severity_counts[severity] += 1
            if vulnerability.cvss_score is not None:
                cvss_scores.append(vulnerability.cvss_score)
        
        average_cvss = sum(cvss_scores) / len(cvss_scores) if cvss_scores else 0.0
        
        return {
            "known_count": len(unique_vulnerabilities),
            "high_count": severity_counts["HIGH"],
            "medium_count": severity_counts["MEDIUM"],
            "critical_count": severity_counts["CRITICAL"],
            "average_cvss": average_cvss,
        }

    def _find_vulnerabilities_for_package(self, package_name: str) -> List[Vulnerability]:
        """Find vulnerabilities matching a package name using the cached package index."""
        normalized_name = self._normalize_package_name(package_name)
        return self._vulnerability_package_index.get(normalized_name, [])

    def _build_vulnerability_package_index(self) -> None:
        """Build index of vulnerabilities by package name."""
        package_index: Dict[str, List[Vulnerability]] = {}
        
        for vulnerability in self.db.scalars(select(Vulnerability)).all():
            if vulnerability.raw_json and "configurations" in vulnerability.raw_json:
                for config in vulnerability.raw_json["configurations"]:
                    if "nodes" in config:
                        for node in config["nodes"]:
                            if "cpeMatch" in node:
                                for match in node["cpeMatch"]:
                                    if "criteria" in match:
                                        cpe_str = match["criteria"]
                                        # Extract package name from CPE
                                        package_name = self._extract_package_from_cpe(cpe_str)
                                        if package_name:
                                            normalized = self._normalize_package_name(package_name)
                                            if normalized not in package_index:
                                                package_index[normalized] = []
                                            package_index[normalized].append(vulnerability)
        
        self._vulnerability_package_index = package_index

    @staticmethod
    def _normalize_package_name(package_name: str) -> str:
        """Normalize package name for matching."""
        return package_name.lower().strip().replace("_", "-")

    @staticmethod
    def _extract_package_from_cpe(cpe_str: str) -> str:
        """
        Extract package name from CPE string.
        CPE format: cpe:2.3:a:vendor:product:version:...
        """
        parts = cpe_str.split(":")
        if len(parts) >= 5:
            # parts[3] = vendor, parts[4] = product
            return parts[4] if parts[4] else ""
        return ""

    @staticmethod
    def _repository_age_days(repository: Repository) -> float:
        return float(max((repository.updated_at - repository.created_at).days, 0))

    @staticmethod
    def _dependency_update_frequency(features: Dict[str, float]) -> float:
        configured_value = features.get("dependency_update_frequency", 0.0)
        if configured_value > 0.0:
            return configured_value

        active_days = max(features.get("active_days", 0.0), 1.0)
        return float(features.get("dependency_change_commits", 0.0) / max(active_days / 30.0, 1.0))

    @staticmethod
    def _health_score(features: Dict[str, float]) -> float:
        churn_penalty = min(features["code_churn"] / 10000.0, 1.0) * 25.0
        temporal_penalty = min(
            features["weekend_commit_ratio"] + features["off_hours_commit_ratio"],
            1.0,
        ) * 20.0
        dependency_penalty = min(features["dependency_change_commits"] / 20.0, 1.0) * 20.0
        contributor_bonus = min(features["contributor_count"], 10.0) * 2.0
        score = 100.0 - churn_penalty - temporal_penalty - dependency_penalty + contributor_bonus
        return max(0.0, min(score, 100.0))
