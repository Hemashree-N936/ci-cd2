import json
import sys
from pathlib import Path
from importlib.util import spec_from_file_location, module_from_spec

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from platform_core.db.base import Base
from platform_core.models.repository import Repository
from platform_core.models.commit import Commit


def _load_generate_ci_report_module():
    """Load generate_ci_report.py as a module."""
    script_path = Path(__file__).parent.parent / "scripts" / "generate_ci_report.py"
    spec = spec_from_file_location("generate_ci_report", script_path)
    module = module_from_spec(spec)
    sys.modules["generate_ci_report"] = module
    spec.loader.exec_module(module)
    return module


def test_ci_report_generator_exports_json(tmp_path: Path) -> None:
    """Test that CI report generator exports valid JSON."""
    generate_ci_report = _load_generate_ci_report_module()
    CIReportGenerator = generate_ci_report.CIReportGenerator

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with TestSessionLocal() as session:
        # Create minimal repository record for testing
        repo = Repository(
            name="test-repo",
            url="https://github.com/test/repo",
        )
        session.add(repo)
        session.commit()

    output_file = tmp_path / "test-report.json"
    generator = CIReportGenerator(repo_path=tmp_path)
    report = generator.generate_report(output_path=output_file)

    assert output_file.exists()
    assert report is not None

    # Validate JSON structure
    report_content = json.loads(output_file.read_text(encoding="utf-8"))
    assert "timestamp" in report_content
    assert "repository_path" in report_content
    assert "overall_risk_score" in report_content
    assert "risk_level" in report_content
    assert "pre_commit_scan" in report_content
    assert "repository_analysis" in report_content
    assert "ml_prediction" in report_content
    assert "summary" in report_content


def test_risk_score_to_level_classification() -> None:
    """Test risk score to risk level classification."""
    generate_ci_report = _load_generate_ci_report_module()
    CIReportGenerator = generate_ci_report.CIReportGenerator

    assert CIReportGenerator._risk_score_to_level(0.0) == "LOW"
    assert CIReportGenerator._risk_score_to_level(33.0) == "LOW"
    assert CIReportGenerator._risk_score_to_level(34.0) == "MEDIUM"
    assert CIReportGenerator._risk_score_to_level(66.0) == "MEDIUM"
    assert CIReportGenerator._risk_score_to_level(67.0) == "HIGH"
    assert CIReportGenerator._risk_score_to_level(100.0) == "HIGH"


def test_ci_report_contains_required_fields(tmp_path: Path) -> None:
    """Test that generated report contains all required fields."""
    generate_ci_report = _load_generate_ci_report_module()
    CIReportGenerator = generate_ci_report.CIReportGenerator

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with TestSessionLocal() as session:
        repo = Repository(
            name="test-repo",
            url="https://github.com/test/repo",
        )
        session.add(repo)
        session.commit()

    output_file = tmp_path / "required-fields-test.json"
    generator = CIReportGenerator(repo_path=tmp_path)
    report = generator.generate_report(output_path=output_file)

    # Check required top-level fields
    required_fields = [
        "timestamp",
        "repository_path",
        "overall_risk_score",
        "risk_level",
        "summary",
    ]
    for field in required_fields:
        assert field in report, f"Missing required field: {field}"

    # Check summary fields
    assert "pass" in report["summary"]
    assert "message" in report["summary"]


def test_ci_report_risk_level_affects_pass_status(tmp_path: Path) -> None:
    """Test that risk level correctly determines pass/fail status."""
    generate_ci_report = _load_generate_ci_report_module()
    CIReportGenerator = generate_ci_report.CIReportGenerator

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)

    output_file = tmp_path / "pass-fail-test.json"
    generator = CIReportGenerator(repo_path=tmp_path)

    # Test LOW risk
    report_low = generator._consolidate_report(
        pre_commit_findings={"status": "success", "risk_score": 10.0, "findings": []},
        repository_metrics={"status": "success", "metrics": {}},
        ml_prediction={"status": "success", "risk_score": 10.0},
    )
    assert report_low["risk_level"] == "LOW"
    assert report_low["summary"]["pass"] is True

    # Test MEDIUM risk
    report_med = generator._consolidate_report(
        pre_commit_findings={"status": "success", "risk_score": 50.0, "findings": []},
        repository_metrics={"status": "success", "metrics": {}},
        ml_prediction={"status": "success", "risk_score": 50.0},
    )
    assert report_med["risk_level"] == "MEDIUM"
    assert report_med["summary"]["pass"] is True

    # Test HIGH risk
    report_high = generator._consolidate_report(
        pre_commit_findings={"status": "success", "risk_score": 80.0, "findings": []},
        repository_metrics={"status": "success", "metrics": {}},
        ml_prediction={"status": "success", "risk_score": 80.0},
    )
    assert report_high["risk_level"] == "HIGH"
    assert report_high["summary"]["pass"] is False
