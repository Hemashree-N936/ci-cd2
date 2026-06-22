from __future__ import annotations

import re
from importlib import metadata
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from platform_core.models.vulnerability import Vulnerability
from platform_core.services.vulnerability_intelligence_service import VulnerabilityIntelligenceService

HIGH_RISK_DEPENDENCY_SCORE = 20.0


CPE_URI_PATTERN = re.compile(
    r"^cpe:2\.3:[aho]:(?P<vendor>[^:]+):(?P<product>[^:]+):(?P<version>[^:]*):",
    re.IGNORECASE,
)
REQUIREMENT_COMMENT_PATTERN = re.compile(r"(?P<content>[^#]*)(#.*)?$")
EXTRAS_PATTERN = re.compile(r"^(?P<name>[^[\]]+)(?:\[(?P<extras>[^\]]+)\])?$")
VERSION_OPERATOR_PATTERN = re.compile(r"(==|>=|<=|~=|>|<|!=)")


class DependencyAnalysisService:
    """Analyze declared Python dependencies and compare them against stored vulnerability data."""

    def __init__(self, db: Session, vulnerability_service: Optional[VulnerabilityIntelligenceService] = None) -> None:
        self.db = db
        self.vulnerability_service = vulnerability_service or VulnerabilityIntelligenceService(db)
        self._package_index: Optional[Dict[str, List[Vulnerability]]] = None

    def analyze_requirements_file(self, requirements_path: Path) -> Dict[str, Any]:
        if not requirements_path.exists():
            raise FileNotFoundError(f"Requirements file not found: {requirements_path}")

        dependencies = []
        for line in requirements_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parsed = self._parse_requirement_line(line)
            if parsed:
                dependencies.append(parsed)

        reports = [self.analyze_dependency(name, version, ecosystem) for name, version, ecosystem in dependencies]
        return self._summarize_reports(reports)

    def analyze_dependency(
        self,
        package_name: str,
        version_specifier: Optional[str] = None,
        ecosystem: str = "python",
    ) -> Dict[str, Any]:
        normalized_name = self._normalize_package_name(package_name)
        configured_version = version_specifier or "unspecified"
        installed_version = self._installed_package_version(normalized_name)
        vulnerabilities = self._find_vulnerabilities_for_package(normalized_name, ecosystem)

        severity_counts = self._count_vulnerabilities_by_severity(vulnerabilities)
        max_cvss = max((vul.cvss_score or 0.0) for vul in vulnerabilities) if vulnerabilities else 0.0
        risk_score = self._calculate_risk_score(vulnerabilities, installed_version)

        return {
            "package_name": package_name,
            "ecosystem": ecosystem,
            "configured_version": configured_version,
            "installed_version": installed_version,
            "vulnerability_count": len(vulnerabilities),
            "critical_vulnerability_count": severity_counts.get("CRITICAL", 0),
            "high_vulnerability_count": severity_counts.get("HIGH", 0),
            "medium_vulnerability_count": severity_counts.get("MEDIUM", 0),
            "low_vulnerability_count": severity_counts.get("LOW", 0),
            "max_cvss_score": max_cvss,
            "risk_score": risk_score,
            "matched_cve_ids": [vul.cve_id for vul in vulnerabilities],
        }

    def _summarize_reports(self, reports: List[Dict[str, Any]]) -> Dict[str, Any]:
        total_dependencies = len(reports)
        high_risk_dependencies = sum(1 for report in reports if report["risk_score"] >= HIGH_RISK_DEPENDENCY_SCORE)
        overall_risk = float(sum(report["risk_score"] for report in reports) / total_dependencies) if total_dependencies else 0.0
        return {
            "total_dependencies": total_dependencies,
            "high_risk_dependencies": high_risk_dependencies,
            "overall_dependency_risk": round(overall_risk, 2),
            "dependencies": reports,
        }

    def _parse_requirement_line(self, line: str) -> Optional[Tuple[str, Optional[str], str]]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            return None

        comment_match = REQUIREMENT_COMMENT_PATTERN.match(stripped)
        if comment_match:
            stripped = comment_match.group("content").strip()

        if not stripped:
            return None

        if stripped.startswith("-r "):
            return None

        if "egg=" in stripped:
            egg_name = stripped.split("egg=", 1)[1].split("&", 1)[0]
            parsed_name = self._normalize_package_name(egg_name)
            return parsed_name, None, "python"

        operator_match = VERSION_OPERATOR_PATTERN.search(stripped)
        if operator_match:
            operator = operator_match.group(1)
            name, version = stripped.split(operator, 1)
            package_name = self._normalize_package_name(name.strip())
            return package_name, f"{operator}{version.strip()}", "python"

        package_name = self._normalize_package_name(stripped)
        return package_name, None, "python"

    @staticmethod
    def _normalize_package_name(package_name: str) -> str:
        match = EXTRAS_PATTERN.match(package_name)
        if not match:
            return package_name.lower().replace("_", "-")
        name = match.group("name").strip().lower()
        return name.replace("_", "-")

    @staticmethod
    def _installed_package_version(package_name: str) -> Optional[str]:
        try:
            return metadata.version(package_name)
        except metadata.PackageNotFoundError:
            return None

    def _find_vulnerabilities_for_package(self, package_name: str, ecosystem: str) -> List[Vulnerability]:
        package_name = self._normalize_package_name(package_name)
        if self._package_index is None:
            self._package_index = self._build_package_index()

        matched = self._package_index.get(package_name, [])
        if matched:
            return matched

        fallback = []
        for vulnerability in self.db.scalars(select(Vulnerability)).all():
            if self._package_name_in_vulnerability(package_name, vulnerability):
                fallback.append(vulnerability)
        return fallback

    def _build_package_index(self) -> Dict[str, List[Vulnerability]]:
        package_index: Dict[str, List[Vulnerability]] = {}
        for vulnerability in self.db.scalars(select(Vulnerability)).all():
            references = self._extract_package_references(vulnerability.raw_json)
            for reference in references:
                package_index.setdefault(reference, []).append(vulnerability)
        return package_index

    @staticmethod
    def _extract_package_references(raw_json: Any) -> Set[str]:
        if not isinstance(raw_json, dict):
            return set()

        references: Set[str] = set()
        config = raw_json.get("cve", raw_json).get("configurations") if isinstance(raw_json.get("cve", raw_json), dict) else None
        if config and isinstance(config, dict):
            for node in config.get("nodes", []) or []:
                references.update(DependencyAnalysisService._extract_names_from_configuration_node(node))

        if not references:
            text = str(raw_json).lower()
            for match in CPE_URI_PATTERN.finditer(text):
                references.add(match.group("product").lower())
        return {DependencyAnalysisService._normalize_package_name(name) for name in references}

    @staticmethod
    def _extract_names_from_configuration_node(node: Any) -> Set[str]:
        names: Set[str] = set()
        if not isinstance(node, dict):
            return names

        for cpe_match in node.get("cpeMatch", []) or []:
            if not isinstance(cpe_match, dict):
                continue
            uri = cpe_match.get("cpe23Uri") or cpe_match.get("criteria")
            if isinstance(uri, str):
                match = CPE_URI_PATTERN.match(uri)
                if match:
                    names.add(match.group("product").lower())

        for child in node.get("children", []) or []:
            names.update(DependencyAnalysisService._extract_names_from_configuration_node(child))

        return names

    @staticmethod
    def _package_name_in_vulnerability(package_name: str, vulnerability: Vulnerability) -> bool:
        if not vulnerability.raw_json:
            return False

        if package_name in dependency_name_tokens(vulnerability.raw_json):
            return True

        summary = (vulnerability.summary or "").lower()
        if package_name in summary:
            return True

        return False

    @staticmethod
    def _count_vulnerabilities_by_severity(vulnerabilities: List[Vulnerability]) -> Dict[str, int]:
        counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for vulnerability in vulnerabilities:
            severity = (vulnerability.severity or "").upper()
            if severity in counts:
                counts[severity] += 1
        return counts

    @staticmethod
    def _calculate_risk_score(vulnerabilities: List[Vulnerability], installed_version: Optional[str]) -> float:
        if not vulnerabilities:
            return 0.0

        score = 0.0
        for vulnerability in vulnerabilities:
            severity = (vulnerability.severity or "").upper()
            if severity == "CRITICAL":
                score += 28.0
            elif severity == "HIGH":
                score += 18.0
            elif severity == "MEDIUM":
                score += 9.0
            elif severity == "LOW":
                score += 4.0
            else:
                score += 2.0

            if vulnerability.cvss_score is not None:
                score += min(5.0, float(vulnerability.cvss_score) / 2.0)

        if installed_version is None:
            score += 5.0

        return round(min(score, 100.0), 2)


def dependency_name_tokens(raw_json: Any) -> Set[str]:
    if not isinstance(raw_json, dict):
        return set()
    tokens: Set[str] = set()
    text = str(raw_json).lower()
    for token in re.findall(r"[a-z0-9][a-z0-9\-_.]+", text):
        tokens.add(token.replace("_", "-").strip("-_."))
    return tokens


if __name__ == "__main__":
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Analyze Python dependencies and compare with vulnerability data.")
    parser.add_argument("requirements", type=Path, help="Path to requirements.txt")
    parser.add_argument("--output", type=Path, help="JSON output path")
    args = parser.parse_args()

    from platform_core.db.init_db import init_db
    from platform_core.db.session import SessionLocal
    from json import dump

    init_db()
    with SessionLocal() as session:
        report = DependencyAnalysisService(session).analyze_requirements_file(args.requirements)
        if args.output:
            with args.output.open("w", encoding="utf-8") as handle:
                dump(report, handle, indent=2)
        else:
            print(report)
