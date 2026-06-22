import json
import subprocess
import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from platform_core.db.base import Base
from platform_core.models.vulnerability import Vulnerability
from platform_core.services.pre_commit_scan_service import PreCommitScanService


def test_scan_files_returns_low_risk_for_clean_files(tmp_path: Path) -> None:
    content = "print('hello world')\n"
    file_path = tmp_path / "main.py"
    file_path.write_text(content, encoding="utf-8")

    service = PreCommitScanService(repo_path=tmp_path, threshold=50.0)
    result = service.scan_files([file_path])

    assert result["risk_score"] == 0.0
    assert result["risk_level"] == "LOW"
    assert result["findings"] == []
    assert result["allow_commit"] is True


def test_scan_files_detects_secret_and_static_findings(tmp_path: Path) -> None:
    content = "aws_access_key_id = 'AKIAEXAMPLEKEY123456'\nprint(eval('1+1'))\n"
    file_path = tmp_path / "unsafe.py"
    file_path.write_text(content, encoding="utf-8")

    service = PreCommitScanService(repo_path=tmp_path, threshold=60.0)
    result = service.scan_files([file_path])

    assert result["risk_score"] > 0.0
    assert result["risk_level"] == "MEDIUM"
    assert result["allow_commit"] is True
    assert any(f["category"] == "secret" for f in result["findings"])
    assert any(f["category"] == "static_analysis" for f in result["findings"])


def test_scan_files_reuses_dependency_analysis_service_for_requirements(tmp_path: Path) -> None:
    requirements_path = tmp_path / "requirements.txt"
    requirements_path.write_text("requests==2.32.3\n", encoding="utf-8")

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
                    },
                }
            },
        )
        session.add(vulnerability)
        session.commit()

        service = PreCommitScanService(repo_path=tmp_path, threshold=100.0, db_session=session)
        result = service.scan_files([requirements_path])

    assert result["risk_score"] > 0.0
    assert result["risk_level"] in {"MEDIUM", "HIGH"}
    assert result["allow_commit"] is True
    assert any(f["category"] == "dependency" for f in result["findings"])
    assert any("overall_dependency_risk" in f["metadata"] for f in result["findings"])


def test_scan_staged_files_uses_git_index(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True, text=True)

    staged_file = repo_dir / "staged.py"
    staged_file.write_text("print('safe')\n", encoding="utf-8")
    subprocess.run(["git", "add", "staged.py"], cwd=repo_dir, check=True, capture_output=True, text=True)

    service = PreCommitScanService(repo_path=repo_dir, threshold=50.0)
    result = service.scan_staged_files()

    assert result["risk_score"] == 0.0
    assert result["risk_level"] == "LOW"
    assert result["allow_commit"] is True
    assert result["findings"] == []


def test_scan_staged_files_blocks_commit_when_threshold_exceeded(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo_block"
    repo_dir.mkdir()
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True, text=True)

    unsafe_file = repo_dir / "unsafe.py"
    unsafe_file.write_text("aws_access_key_id = 'AKIAEXAMPLEKEY123456'\nprint(eval('1+1'))\n", encoding="utf-8")
    subprocess.run(["git", "add", "unsafe.py"], cwd=repo_dir, check=True, capture_output=True, text=True)

    service = PreCommitScanService(repo_path=repo_dir, threshold=10.0)
    result = service.scan_staged_files()

    assert result["risk_score"] > 10.0
    assert result["risk_level"] in {"MEDIUM", "HIGH"}
    assert result["allow_commit"] is False
    assert any("blocked" in recommendation.lower() for recommendation in result["recommendations"])


def test_pre_commit_scan_cli_exports_json_report(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo_json"
    repo_dir.mkdir()
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True, text=True)

    staged_file = repo_dir / "safe.py"
    staged_file.write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "add", "safe.py"], cwd=repo_dir, check=True, capture_output=True, text=True)

    output_file = repo_dir / "scan_report.json"
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "pre_commit_scan.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--repo-path",
            str(repo_dir),
            "--output-json",
            str(output_file),
            "--quiet",
        ],
        cwd=repo_dir,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert output_file.exists()
    report = json.loads(output_file.read_text(encoding="utf-8"))
    assert report["risk_score"] == 0.0
    assert report["allow_commit"] is True
    assert report["findings"] == []


def test_pre_commit_scan_cli_quiet_flag_suppresses_console_output(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo_quiet"
    repo_dir.mkdir()
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True, text=True)

    staged_file = repo_dir / "safe.py"
    staged_file.write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "add", "safe.py"], cwd=repo_dir, check=True, capture_output=True, text=True)

    script_path = Path(__file__).resolve().parents[1] / "scripts" / "pre_commit_scan.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--repo-path",
            str(repo_dir),
            "--quiet",
        ],
        cwd=repo_dir,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == ""
    assert result.stderr.strip() == ""
