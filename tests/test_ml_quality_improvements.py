"""
Comprehensive tests for ML training quality improvements.

Tests cover:
- Feature scaling and normalization
- Improved confidence scoring
- Model evaluation metrics
- Feature importance analysis
- Outlier detection
"""

import pytest
import math
from platform_core.services.ml.feature_scaling import FeatureScaler
from platform_core.services.ml.model_evaluation import ModelEvaluationService
from platform_core.services.ml.risk_scoring import RiskScoringEngine


class TestFeatureScaler:
    """Tests for feature scaling and normalization."""

    def test_scaler_computes_statistics(self):
        """Test that scaler correctly computes min, max, mean, std."""
        data = [
            {"feature_a": 10.0, "feature_b": 100.0},
            {"feature_a": 20.0, "feature_b": 200.0},
            {"feature_a": 30.0, "feature_b": 300.0},
        ]
        
        scaler = FeatureScaler()
        scaler.compute_statistics(data)
        
        stats_a = scaler.feature_stats["feature_a"]
        assert stats_a["min"] == 10.0
        assert stats_a["max"] == 30.0
        assert stats_a["mean"] == 20.0
        assert stats_a["count"] == 3

    def test_minmax_normalization(self):
        """Test min-max normalization to [0, 1]."""
        data = [
            {"feature": 0.0},
            {"feature": 50.0},
            {"feature": 100.0},
        ]
        
        scaler = FeatureScaler()
        normalized = scaler.normalize_features(data, method="minmax")
        
        assert normalized[0]["feature"] == 0.0
        assert normalized[1]["feature"] == pytest.approx(0.5, abs=0.01)
        assert normalized[2]["feature"] == 1.0

    def test_zscore_normalization(self):
        """Test z-score normalization."""
        data = [
            {"feature": 10.0},
            {"feature": 20.0},
            {"feature": 30.0},
        ]
        
        scaler = FeatureScaler()
        normalized = scaler.normalize_features(data, method="zscore")
        
        # After z-score, mean should be ~0
        values = [row["feature"] for row in normalized]
        mean = sum(values) / len(values)
        assert mean == pytest.approx(0.0, abs=0.01)

    def test_robust_normalization(self):
        """Test robust normalization resistant to outliers."""
        data = [
            {"feature": 10.0},
            {"feature": 20.0},
            {"feature": 30.0},
            {"feature": 1000.0},  # Outlier
        ]
        
        scaler = FeatureScaler()
        normalized = scaler.normalize_features(data, method="robust")
        
        # Robust scaling should handle outlier better
        assert len(normalized) == 4
        assert isinstance(normalized[0]["feature"], float)

    def test_outlier_detection(self):
        """Test outlier detection using z-score."""
        data = [
            {"feature": 1.0},
            {"feature": 2.0},
            {"feature": 3.0},
            {"feature": 1000.0},  # Extreme outlier
        ]
        
        scaler = FeatureScaler()
        scaler.compute_statistics(data)
        outliers = scaler.detect_outliers(data, threshold=2.0)
        
        # Should detect extreme values
        assert len(outliers) >= 1

    def test_feature_distributions_reporting(self):
        """Test retrieval of feature distribution statistics."""
        data = [
            {"x": 1.0, "y": 10.0},
            {"x": 2.0, "y": 20.0},
            {"x": 3.0, "y": 30.0},
        ]
        
        scaler = FeatureScaler()
        scaler.compute_statistics(data)
        distributions = scaler.get_feature_distributions()
        
        assert "x" in distributions
        assert "y" in distributions
        assert distributions["x"]["mean"] == 2.0
        assert distributions["y"]["mean"] == 20.0

    def test_feature_importance_scores(self):
        """Test feature importance calculation based on variance and correlation."""
        feature_matrix = [
            {"feature1": 1.0, "feature2": 10.0},
            {"feature1": 2.0, "feature2": 20.0},
            {"feature1": 3.0, "feature2": 30.0},
            {"feature1": 4.0, "feature2": 40.0},
        ]
        labels = [0, 0, 1, 1]
        
        scaler = FeatureScaler()
        importance = scaler.get_feature_importance_scores(feature_matrix, labels)
        
        assert "feature1" in importance
        assert "feature2" in importance
        # Both features highly correlated with label, should have similar importance
        assert importance["feature1"] > 0
        assert importance["feature2"] > 0


class TestImprovedConfidenceScoring:
    """Tests for improved confidence scoring with entropy."""

    def test_confidence_is_high_at_certainty(self):
        """Confidence should be 1.0 at extremes."""
        assert RiskScoringEngine.confidence_for_probability(0.0) == 1.0
        assert RiskScoringEngine.confidence_for_probability(1.0) == 1.0

    def test_confidence_is_low_at_uncertainty(self):
        """Confidence should be ~0.5 at probability 0.5."""
        confidence = RiskScoringEngine.confidence_for_probability(0.5)
        assert confidence < 0.6  # Should be around 0.5

    def test_confidence_increases_with_probability(self):
        """Confidence should generally increase away from 0.5."""
        conf_low = RiskScoringEngine.confidence_for_probability(0.4)
        conf_mid = RiskScoringEngine.confidence_for_probability(0.5)
        conf_high = RiskScoringEngine.confidence_for_probability(0.6)
        
        # Confidence increases as we move away from 0.5
        assert conf_low > conf_mid
        assert conf_high > conf_mid

    def test_confidence_clamped_to_valid_range(self):
        """Confidence should be in [0, 1]."""
        for prob in [-0.1, 0.0, 0.25, 0.5, 0.75, 1.0, 1.1]:
            conf = RiskScoringEngine.confidence_for_probability(prob)
            assert 0.0 <= conf <= 1.0

    def test_risk_level_classification(self):
        """Test risk level classification boundaries."""
        assert RiskScoringEngine.level_for_score(0.2) == "low"
        assert RiskScoringEngine.level_for_score(0.5) == "medium"
        assert RiskScoringEngine.level_for_score(0.8) == "high"

    def test_summarize_includes_confidence(self):
        """Test that risk summary includes calibrated confidence."""
        summary = RiskScoringEngine.summarize(
            repository_id=1,
            probability=0.75,
            features={"code_churn": 100.0}
        )
        
        assert "confidence" in summary
        assert 0.0 <= summary["confidence"] <= 1.0
        assert summary["risk_score"] == 0.75

    def test_recommendation_varies_with_confidence(self):
        """Test that recommendations change based on confidence."""
        # High risk with high confidence
        rec_high_conf = RiskScoringEngine._recommendation("high", confidence=0.9)
        assert "BLOCK" in rec_high_conf.upper()
        
        # High risk with low confidence
        rec_low_conf = RiskScoringEngine._recommendation("high", confidence=0.5)
        assert "WARNING" in rec_low_conf.upper()


class TestModelEvaluation:
    """Tests for model evaluation service."""

    def test_feature_importance_analysis(self):
        """Test feature importance analysis and ranking."""
        importances = [0.3, 0.5, 0.1, 0.05, 0.05]
        names = ["feat1", "feat2", "feat3", "feat4", "feat5"]
        
        analysis = ModelEvaluationService.feature_importance_analysis(
            importances, names, top_n=3
        )
        
        assert analysis["total_features"] == 5
        assert len(analysis["top_features"]) == 3
        assert analysis["top_features"][0]["feature"] == "feat2"  # Highest importance

    def test_feature_importance_cumulative_ratio(self):
        """Test cumulative importance calculation."""
        importances = [0.4, 0.3, 0.2, 0.1]
        names = ["a", "b", "c", "d"]
        
        analysis = ModelEvaluationService.feature_importance_analysis(
            importances, names, top_n=4
        )
        
        # Top 2 features should account for 70% of importance
        assert analysis["cumulative_importance"][1]["cumulative_ratio"] == pytest.approx(0.7, abs=0.01)

    def test_specificity_calculation(self):
        """Test specificity (true negative rate) calculation."""
        y_true = [0, 0, 1, 1]
        y_pred = [0, 1, 1, 1]
        
        specificity = ModelEvaluationService._specificity_score(y_true, y_pred)
        
        # TN=1, FP=1, so specificity = 1/(1+1) = 0.5
        assert specificity == pytest.approx(0.5, abs=0.01)

    def test_roc_auc_safe_handles_errors(self):
        """Test that ROC-AUC calculation handles edge cases."""
        # Edge case: all same labels
        y_true = [1, 1, 1, 1]
        y_proba = [0.5, 0.6, 0.7, 0.8]
        
        # Mock metrics module
        class MockMetrics:
            @staticmethod
            def roc_auc_score(y_true, y_proba):
                raise ValueError("Only one class present in y_true")
        
        roc_auc = ModelEvaluationService._roc_auc_safe(
            y_true, y_proba, MockMetrics()
        )
        
        assert roc_auc == 0.0  # Safe default

    def test_precision_recall_threshold_analysis(self):
        """Test precision-recall analysis across thresholds."""
        y_test = [0, 0, 1, 1]
        y_proba = [0.1, 0.3, 0.7, 0.9]
        
        # Mock metrics for testing
        class MockMetrics:
            @staticmethod
            def precision_score(y_true, y_pred, zero_division=0):
                return sum(1 for i in range(len(y_pred)) if y_pred[i] == 1 and y_true[i] == 1) / max(1, sum(y_pred))
            
            @staticmethod
            def recall_score(y_true, y_pred, zero_division=0):
                return sum(1 for i in range(len(y_pred)) if y_pred[i] == 1 and y_true[i] == 1) / max(1, sum(y_true))
        
        analysis = ModelEvaluationService.precision_recall_analysis(
            y_test, y_proba, thresholds=[0.3, 0.5, 0.7], metrics_module=MockMetrics()
        )
        
        assert "threshold_analysis" in analysis
        assert len(analysis["threshold_analysis"]) > 0


class TestMLQualityMetrics:
    """Tests for overall ML quality metrics."""

    def test_risk_scoring_complete_workflow(self):
        """Test complete risk scoring workflow."""
        features = {
            "code_churn": 500.0,
            "high_vulnerability_count": 3.0,
            "critical_vulnerability_count": 1.0,
            "off_hours_commit_ratio": 0.4,
            "weekend_commit_ratio": 0.3,
            "dependency_change_commits": 5.0,
        }
        
        # High risk prediction
        summary = RiskScoringEngine.summarize(
            repository_id=42,
            probability=0.85,
            features=features
        )
        
        assert summary["repository_id"] == 42
        assert summary["risk_level"] == "high"
        assert summary["risk_score"] == 0.85
        assert summary["confidence"] > 0.0  # Should have some confidence
        assert "top_drivers" in summary
        assert "recommendation" in summary
        assert len(summary["top_drivers"]) == 3

    def test_low_risk_with_high_confidence(self):
        """Test low risk with high confidence."""
        features = {
            "code_churn": 50.0,
            "high_vulnerability_count": 0.0,
            "critical_vulnerability_count": 0.0,
        }
        
        summary = RiskScoringEngine.summarize(
            repository_id=1,
            probability=0.05,
            features=features
        )
        
        assert summary["risk_level"] == "low"
        assert summary["confidence"] > 0.0
        assert "recommendation" in summary

    def test_medium_risk_with_uncertainty(self):
        """Test medium risk with lower confidence."""
        features = {
            "code_churn": 300.0,
            "high_vulnerability_count": 2.0,
        }
        
        summary = RiskScoringEngine.summarize(
            repository_id=2,
            probability=0.55,
            features=features
        )
        
        assert summary["risk_level"] == "medium"
        assert summary["confidence"] < 0.7


class TestDataQualityDetection:
    """Tests for data quality detection in features."""

    def test_empty_data_handling(self):
        """Test handling of empty feature matrices."""
        scaler = FeatureScaler()
        scaler.compute_statistics([])
        
        stats = scaler.get_feature_distributions()
        assert stats == {}

    def test_single_value_handling(self):
        """Test handling of constant features."""
        data = [
            {"constant": 5.0},
            {"constant": 5.0},
            {"constant": 5.0},
        ]
        
        scaler = FeatureScaler()
        scaler.compute_statistics(data)
        
        # Normalization should handle zero variance
        normalized = scaler.normalize_features(data, method="minmax")
        assert all(row["constant"] == 0.0 for row in normalized)

    def test_missing_values_handling(self):
        """Test handling of missing values in feature matrix."""
        data = [
            {"feature_a": 10.0},
            {"feature_a": 20.0},
            {"feature_b": 100.0},  # feature_a missing
        ]
        
        scaler = FeatureScaler()
        scaler.compute_statistics(data)
        
        # Should handle gracefully
        assert scaler.feature_stats is not None


class TestCalibrationMetrics:
    """Tests for probability calibration."""

    def test_entropy_based_confidence(self):
        """Test entropy calculation for confidence scoring."""
        # At p=0.5, entropy is maximized (maximum uncertainty)
        conf_050 = RiskScoringEngine.confidence_for_probability(0.5)
        
        # At p=0.0 or p=1.0, entropy is minimized (maximum certainty)
        conf_000 = RiskScoringEngine.confidence_for_probability(0.0)
        conf_100 = RiskScoringEngine.confidence_for_probability(1.0)
        
        assert conf_000 > conf_050
        assert conf_100 > conf_050
        assert conf_000 == conf_100

    def test_extreme_probability_handling(self):
        """Test handling of extreme probability values."""
        # Just below 0 should be clamped
        assert RiskScoringEngine.confidence_for_probability(-0.1) > 0.0
        
        # Just above 1 should be clamped
        assert RiskScoringEngine.confidence_for_probability(1.1) <= 1.0
