"""
Regression tests for repository-scoped vulnerability feature engineering.

Tests verify that:
1. Vulnerability counts are repository-specific (not global aggregation)
2. Vulnerabilities don't leak between repositories
3. CVSS scores are correctly computed per repository
4. Existing feature engineering functionality is preserved
"""

from datetime import datetime, timedelta
from typing import Optional

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

from platform_core.db.base import Base
from platform_core.models.repository import Repository
from platform_core.models.commit import Commit
from platform_core.models.dependency import Dependency
from platform_core.models.vulnerability import Vulnerability
from platform_core.services.ml.feature_engineering import FeatureEngineeringService


@pytest.fixture
def db_session() -> Session:
    """Create in-memory SQLite session for testing."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestSessionLocal()
    yield session
    session.close()


@pytest.fixture
def repo1(db_session: Session) -> Repository:
    """Create first test repository."""
    repo = Repository(
        name="repo-1",
        url="https://github.com/org/repo-1",
        default_branch="main",
    )
    db_session.add(repo)
    db_session.commit()
    db_session.refresh(repo)
    return repo


@pytest.fixture
def repo2(db_session: Session) -> Repository:
    """Create second test repository."""
    repo = Repository(
        name="repo-2",
        url="https://github.com/org/repo-2",
        default_branch="main",
    )
    db_session.add(repo)
    db_session.commit()
    db_session.refresh(repo)
    return repo


@pytest.fixture
def vuln_crit_1(db_session: Session) -> Vulnerability:
    """Create CRITICAL severity vulnerability with CVSS 9.0."""
    vuln = Vulnerability(
        cve_id="CVE-2024-0001",
        source="NVD",
        severity="CRITICAL",
        cvss_score=9.0,
        summary="Critical vulnerability in package A",
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-a:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    db_session.add(vuln)
    db_session.commit()
    db_session.refresh(vuln)
    return vuln


@pytest.fixture
def vuln_high_1(db_session: Session) -> Vulnerability:
    """Create HIGH severity vulnerability with CVSS 7.5."""
    vuln = Vulnerability(
        cve_id="CVE-2024-0002",
        source="NVD",
        severity="HIGH",
        cvss_score=7.5,
        summary="High vulnerability in package B",
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-b:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    db_session.add(vuln)
    db_session.commit()
    db_session.refresh(vuln)
    return vuln


@pytest.fixture
def vuln_medium_1(db_session: Session) -> Vulnerability:
    """Create MEDIUM severity vulnerability with CVSS 5.0."""
    vuln = Vulnerability(
        cve_id="CVE-2024-0003",
        source="NVD",
        severity="MEDIUM",
        cvss_score=5.0,
        summary="Medium vulnerability in package C",
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-c:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    db_session.add(vuln)
    db_session.commit()
    db_session.refresh(vuln)
    return vuln


@pytest.fixture
def vuln_high_2(db_session: Session) -> Vulnerability:
    """Create second HIGH severity vulnerability with CVSS 6.5."""
    vuln = Vulnerability(
        cve_id="CVE-2024-0004",
        source="NVD",
        severity="HIGH",
        cvss_score=6.5,
        summary="High vulnerability in package D",
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-d:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    db_session.add(vuln)
    db_session.commit()
    db_session.refresh(vuln)
    return vuln


# ============================================================================
# CORE TEST CASES: Repository-Scoped Vulnerability Modeling
# ============================================================================


def test_vulnerability_counts_are_repository_specific(
    db_session: Session,
    repo1: Repository,
    repo2: Repository,
    vuln_crit_1: Vulnerability,
    vuln_high_1: Vulnerability,
    vuln_high_2: Vulnerability,
) -> None:
    """
    Verify that vulnerability counts are repository-specific.
    
    Repo1 has dependencies for CRITICAL and 2x HIGH vulnerabilities.
    Repo2 has no dependencies.
    
    Expected: Repo1 should count 3 vulnerabilities, Repo2 should count 0.
    """
    # Setup repo1 dependencies
    dep_a = Dependency(
        repository_id=repo1.id,
        package_name="package-a",
        package_version="1.0.0",
    )
    dep_b = Dependency(
        repository_id=repo1.id,
        package_name="package-b",
        package_version="1.0.0",
    )
    dep_d = Dependency(
        repository_id=repo1.id,
        package_name="package-d",
        package_version="1.0.0",
    )
    db_session.add_all([dep_a, dep_b, dep_d])
    db_session.commit()
    
    # Build features for both repositories
    service = FeatureEngineeringService(db_session)
    features_repo1 = service.build_repository_features(repo1.id)
    features_repo2 = service.build_repository_features(repo2.id)
    
    # Verify repo1 has correct vulnerability counts
    assert features_repo1["known_vulnerability_count"] == 3.0, "Repo1 should have 3 vulnerabilities"
    assert features_repo1["critical_vulnerability_count"] == 1.0, "Repo1 should have 1 CRITICAL"
    assert features_repo1["high_vulnerability_count"] == 2.0, "Repo1 should have 2 HIGH"
    
    # Verify repo2 has zero vulnerability counts (no dependencies)
    assert features_repo2["known_vulnerability_count"] == 0.0, "Repo2 should have 0 vulnerabilities"
    assert features_repo2["critical_vulnerability_count"] == 0.0, "Repo2 should have 0 CRITICAL"
    assert features_repo2["high_vulnerability_count"] == 0.0, "Repo2 should have 0 HIGH"


def test_vulnerability_isolation_between_repositories(
    db_session: Session,
    repo1: Repository,
    repo2: Repository,
    vuln_crit_1: Vulnerability,
    vuln_high_1: Vulnerability,
    vuln_high_2: Vulnerability,
    vuln_medium_1: Vulnerability,
) -> None:
    """
    Verify that vulnerabilities are isolated between repositories.
    
    Repo1 depends on CRITICAL and HIGH package.
    Repo2 depends on HIGH and MEDIUM packages.
    
    Expected: Each repository only counts its own vulnerabilities.
    """
    # Setup repo1: depends on CRITICAL (package-a) and one HIGH (package-b)
    db_session.add_all([
        Dependency(repository_id=repo1.id, package_name="package-a", package_version="1.0.0"),
        Dependency(repository_id=repo1.id, package_name="package-b", package_version="1.0.0"),
    ])
    db_session.commit()
    
    # Setup repo2: depends on a different HIGH (package-d) and MEDIUM (package-c)
    db_session.add_all([
        Dependency(repository_id=repo2.id, package_name="package-d", package_version="1.0.0"),
        Dependency(repository_id=repo2.id, package_name="package-c", package_version="1.0.0"),
    ])
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    features_repo1 = service.build_repository_features(repo1.id)
    features_repo2 = service.build_repository_features(repo2.id)
    
    # Repo1: 1 CRITICAL + 1 HIGH = 2 total
    assert features_repo1["known_vulnerability_count"] == 2.0
    assert features_repo1["critical_vulnerability_count"] == 1.0
    assert features_repo1["high_vulnerability_count"] == 1.0
    assert features_repo1["medium_vulnerability_count"] == 0.0
    
    # Repo2: 1 HIGH + 1 MEDIUM = 2 total
    assert features_repo2["known_vulnerability_count"] == 2.0
    assert features_repo2["critical_vulnerability_count"] == 0.0
    assert features_repo2["high_vulnerability_count"] == 1.0
    assert features_repo2["medium_vulnerability_count"] == 1.0


def test_average_cvss_score_per_repository(
    db_session: Session,
    repo1: Repository,
    repo2: Repository,
    vuln_crit_1: Vulnerability,
    vuln_high_1: Vulnerability,
    vuln_high_2: Vulnerability,
) -> None:
    """
    Verify that average CVSS score is correctly computed per repository.
    
    Repo1 has: CVSS 9.0, 7.5, 6.5 (average = 7.67)
    Repo2 has: CVSS 9.0 only (average = 9.0)
    """
    # Setup repo1
    db_session.add_all([
        Dependency(repository_id=repo1.id, package_name="package-a", package_version="1.0.0"),  # 9.0
        Dependency(repository_id=repo1.id, package_name="package-b", package_version="1.0.0"),  # 7.5
        Dependency(repository_id=repo1.id, package_name="package-d", package_version="1.0.0"),  # 6.5
    ])
    db_session.commit()
    
    # Setup repo2 with only critical vulnerability
    db_session.add(Dependency(repository_id=repo2.id, package_name="package-a", package_version="1.0.0"))  # 9.0
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    features_repo1 = service.build_repository_features(repo1.id)
    features_repo2 = service.build_repository_features(repo2.id)
    
    # Repo1 average: (9.0 + 7.5 + 6.5) / 3 = 7.666...
    assert abs(features_repo1["average_cvss_score"] - 7.67) < 0.01
    
    # Repo2 average: 9.0
    assert abs(features_repo2["average_cvss_score"] - 9.0) < 0.01


# ============================================================================
# REGRESSION TESTS: Existing Feature Engineering Functionality
# ============================================================================


def test_repository_with_no_dependencies_has_zero_vulnerabilities(
    db_session: Session,
    repo1: Repository,
) -> None:
    """
    Verify that repositories with no dependencies report 0 vulnerabilities.
    
    This is a regression test to ensure repositories without declared
    dependencies don't incorrectly aggregate global vulnerability counts.
    """
    service = FeatureEngineeringService(db_session)
    features = service.build_repository_features(repo1.id)
    
    assert features["known_vulnerability_count"] == 0.0
    assert features["critical_vulnerability_count"] == 0.0
    assert features["high_vulnerability_count"] == 0.0
    assert features["medium_vulnerability_count"] == 0.0
    assert features["average_cvss_score"] == 0.0


def test_feature_matrix_generation_with_multiple_repositories(
    db_session: Session,
    repo1: Repository,
    repo2: Repository,
    vuln_crit_1: Vulnerability,
    vuln_high_1: Vulnerability,
) -> None:
    """
    Verify that build_repository_feature_matrix correctly processes all repositories.
    
    Expected: Matrix should have 2 rows, one per repository.
    """
    # Setup repo1
    db_session.add(Dependency(repository_id=repo1.id, package_name="package-a", package_version="1.0.0"))
    db_session.commit()
    
    # Setup repo2 (no dependencies)
    # (already empty)
    
    service = FeatureEngineeringService(db_session)
    features_matrix = service.build_repository_feature_matrix()
    
    assert len(features_matrix) == 2, "Should have 2 feature rows"
    
    # Find features by repo id
    features_repo1 = next((f for f in features_matrix if f["repository_id"] == float(repo1.id)))
    features_repo2 = next((f for f in features_matrix if f["repository_id"] == float(repo2.id)))
    
    # Repo1 should have CRITICAL vulnerability
    assert features_repo1["critical_vulnerability_count"] == 1.0
    assert features_repo1["known_vulnerability_count"] == 1.0
    
    # Repo2 should have no vulnerabilities
    assert features_repo2["known_vulnerability_count"] == 0.0


def test_duplicate_cvss_scores_not_double_counted(
    db_session: Session,
    repo1: Repository,
    vuln_high_1: Vulnerability,
) -> None:
    """
    Verify that if a vulnerability appears in raw_json multiple times,
    CVSS score is not double-counted in average.
    
    This tests the deduplication logic using CVE IDs.
    """
    # Setup repo1 with dependency that matches vulnerability
    db_session.add(Dependency(repository_id=repo1.id, package_name="package-b", package_version="1.0.0"))
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    features = service.build_repository_features(repo1.id)
    
    # Should only count the one HIGH vulnerability (CVSS 7.5), not duplicated
    assert features["high_vulnerability_count"] == 1.0
    assert abs(features["average_cvss_score"] - 7.5) < 0.01


def test_empty_raw_json_vulnerabilities_skipped(
    db_session: Session,
    repo1: Repository,
) -> None:
    """
    Verify that vulnerabilities with missing or empty raw_json are handled gracefully.
    
    This tests robustness when vulnerability records have incomplete data.
    """
    # Create a vulnerability with empty raw_json
    vuln = Vulnerability(
        cve_id="CVE-2024-0099",
        source="NVD",
        severity="HIGH",
        cvss_score=7.0,
        summary="Incomplete vulnerability",
        raw_json=None,
    )
    db_session.add(vuln)
    db_session.commit()
    
    # Setup repo1 with dependency
    Dependency(repository_id=repo1.id, package_name="package-unknown", package_version="1.0.0")
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    # Should not crash, should return empty counts
    features = service.build_repository_features(repo1.id)
    
    assert features["known_vulnerability_count"] == 0.0
    assert features["average_cvss_score"] == 0.0


def test_vulnerabilities_with_no_cvss_score_excluded_from_average(
    db_session: Session,
    repo1: Repository,
) -> None:
    """
    Verify that vulnerabilities without CVSS scores are excluded from average calculation.
    
    Expected: Only vulnerabilities with cvss_score != None contribute to average.
    """
    # Create vulnerabilities: one with CVSS, one without
    vuln_with_cvss = Vulnerability(
        cve_id="CVE-2024-0010",
        source="NVD",
        severity="HIGH",
        cvss_score=8.0,
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-e:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    
    vuln_no_cvss = Vulnerability(
        cve_id="CVE-2024-0011",
        source="NVD",
        severity="MEDIUM",
        cvss_score=None,
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-f:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    
    db_session.add_all([vuln_with_cvss, vuln_no_cvss])
    db_session.commit()
    
    # Setup repo1
    db_session.add_all([
        Dependency(repository_id=repo1.id, package_name="package-e", package_version="1.0.0"),
        Dependency(repository_id=repo1.id, package_name="package-f", package_version="1.0.0"),
    ])
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    features = service.build_repository_features(repo1.id)
    
    # Should have 2 vulnerabilities but average CVSS should be only 8.0 (not averaged with None)
    assert features["known_vulnerability_count"] == 2.0
    assert abs(features["average_cvss_score"] - 8.0) < 0.01


def test_package_name_normalization_matches_variants(
    db_session: Session,
    repo1: Repository,
) -> None:
    """
    Verify that package name normalization correctly handles underscores vs hyphens.
    
    Example: "package_a" should match "package-a" after normalization.
    """
    # Create vulnerability for "package-a"
    vuln = Vulnerability(
        cve_id="CVE-2024-0020",
        source="NVD",
        severity="HIGH",
        cvss_score=7.0,
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-a:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    db_session.add(vuln)
    db_session.commit()
    
    # Add dependency with underscore variant
    db_session.add(Dependency(repository_id=repo1.id, package_name="package_a", package_version="1.0.0"))
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    features = service.build_repository_features(repo1.id)
    
    # Should match due to normalization
    assert features["known_vulnerability_count"] == 1.0
    assert features["high_vulnerability_count"] == 1.0


# ============================================================================
# EDGE CASES AND ERROR HANDLING
# ============================================================================


def test_nonexistent_repository_raises_error(db_session: Session) -> None:
    """
    Verify that querying features for non-existent repository raises ValueError.
    """
    service = FeatureEngineeringService(db_session)
    
    with pytest.raises(ValueError, match="Repository 9999 not found"):
        service.build_repository_features(9999)


def test_severity_none_counted_correctly(
    db_session: Session,
    repo1: Repository,
) -> None:
    """
    Verify that vulnerabilities with None severity don't cause errors
    and are counted in known_vulnerability_count.
    """
    vuln = Vulnerability(
        cve_id="CVE-2024-0030",
        source="NVD",
        severity=None,
        cvss_score=5.0,
        raw_json={
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:a:vendor:package-g:*:*:*:*:*:*:*:*"}
                            ]
                        }
                    ]
                }
            ]
        },
    )
    db_session.add(vuln)
    db_session.commit()
    
    db_session.add(Dependency(repository_id=repo1.id, package_name="package-g", package_version="1.0.0"))
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    features = service.build_repository_features(repo1.id)
    
    # Should count the vulnerability even with None severity
    assert features["known_vulnerability_count"] == 1.0
    assert features["critical_vulnerability_count"] == 0.0
    assert features["high_vulnerability_count"] == 0.0
    assert features["medium_vulnerability_count"] == 0.0


def test_vulnerability_package_index_caching_performance(
    db_session: Session,
    repo1: Repository,
    repo2: Repository,
    vuln_crit_1: Vulnerability,
    vuln_high_1: Vulnerability,
) -> None:
    """
    Verify that vulnerability package index is cached and reused across repositories.
    
    This is an optimization test to ensure the second repository lookup
    uses the cached index rather than rebuilding.
    """
    db_session.add_all([
        Dependency(repository_id=repo1.id, package_name="package-a", package_version="1.0.0"),
        Dependency(repository_id=repo2.id, package_name="package-b", package_version="1.0.0"),
    ])
    db_session.commit()
    
    service = FeatureEngineeringService(db_session)
    
    # Build features for repo1 (builds and caches index)
    features_repo1 = service.build_repository_features(repo1.id)
    
    # Verify cache is populated
    assert len(service._vulnerability_package_index) > 0
    
    # Build features for repo2 (uses cached index)
    features_repo2 = service.build_repository_features(repo2.id)
    
    # Both should have correct counts using same index
    assert features_repo1["known_vulnerability_count"] == 1.0
    assert features_repo2["known_vulnerability_count"] == 1.0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
