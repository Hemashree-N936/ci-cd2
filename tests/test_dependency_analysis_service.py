from json import dumps
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from platform_core.db.base import Base
from platform_core.models.vulnerability import Vulnerability
from platform_core.services import DependencyAnalysisService


def test_dependency_analysis_service_reports_risk_for_vulnerable_package() -> None:
    requirements_path = Path("requirements_test.txt")
    requirements_path.write_text("requests==2.32.3\n# comment line\n")

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with TestSessionLocal() as session:
        vulnerability = Vulnerability(
            cve_id="CVE-2025-0001-unique-1",
            severity="HIGH",
            cvss_score=8.3,
            summary="requests package contains an example vulnerability",
            raw_json={
                "cve": {
                    "id": "CVE-2025-0001-unique-1",
                    "configurations": {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "cpe23Uri": "cpe:2.3:a:python-requests:requests:2.32.3:*:*:*:*:*:*:*"
                                    }
                                ]
                            }
                        ]
                    }
                }
            },
        )
        session.add(vulnerability)
        session.commit()

        report = DependencyAnalysisService(session).analyze_requirements_file(requirements_path)

    assert report["total_dependencies"] == 1
    assert report["high_risk_dependencies"] == 1
    assert report["overall_dependency_risk"] >= 20.0
    assert report["dependencies"][0]["vulnerability_count"] == 1
    assert report["dependencies"][0]["risk_score"] > 0
    requirements_path.unlink()
