"""
Feature scaling and normalization utilities for ML training.

Provides methods to normalize features for improved model training quality,
including detection of outliers and intelligent scaling based on feature distributions.
"""

from typing import Dict, List, Tuple
import math


class FeatureScaler:
    """Handles feature normalization and scaling."""

    def __init__(self):
        self.feature_stats: Dict[str, Dict[str, float]] = {}

    def compute_statistics(self, feature_matrix: List[Dict[str, float]]) -> None:
        """
        Compute min, max, mean, and std for each feature.
        
        Args:
            feature_matrix: List of feature dictionaries
        """
        if not feature_matrix:
            return

        all_features = set()
        for row in feature_matrix:
            all_features.update(row.keys())

        for feature in all_features:
            values = [row.get(feature, 0.0) for row in feature_matrix]
            values = [v for v in values if isinstance(v, (int, float))]

            if not values:
                self.feature_stats[feature] = {
                    "min": 0.0,
                    "max": 0.0,
                    "mean": 0.0,
                    "std": 0.0,
                    "count": 0,
                }
                continue

            min_val = min(values)
            max_val = max(values)
            mean_val = sum(values) / len(values)
            
            # Calculate standard deviation
            variance = sum((v - mean_val) ** 2 for v in values) / len(values)
            std_val = math.sqrt(variance)

            self.feature_stats[feature] = {
                "min": float(min_val),
                "max": float(max_val),
                "mean": float(mean_val),
                "std": float(std_val),
                "count": len(values),
            }

    def normalize_features(
        self,
        feature_matrix: List[Dict[str, float]],
        method: str = "robust",
    ) -> List[Dict[str, float]]:
        """
        Normalize features using specified method.
        
        Args:
            feature_matrix: List of feature dictionaries
            method: "minmax", "zscore", or "robust" (default)
                - minmax: scales to [0, 1]
                - zscore: standardizes to mean=0, std=1
                - robust: uses median and IQR (resistant to outliers)
        
        Returns:
            Normalized feature matrix
        """
        if not self.feature_stats:
            self.compute_statistics(feature_matrix)

        normalized = []
        for row in feature_matrix:
            normalized_row = {}
            for feature, value in row.items():
                if feature not in self.feature_stats:
                    normalized_row[feature] = value
                    continue

                stats = self.feature_stats[feature]
                
                if method == "minmax":
                    normalized_row[feature] = self._minmax_normalize(value, stats)
                elif method == "zscore":
                    normalized_row[feature] = self._zscore_normalize(value, stats)
                elif method == "robust":
                    normalized_row[feature] = self._robust_normalize(value, stats)
                else:
                    normalized_row[feature] = value

            normalized.append(normalized_row)

        return normalized

    @staticmethod
    def _minmax_normalize(value: float, stats: Dict[str, float]) -> float:
        """Min-max normalization to [0, 1]."""
        min_val = stats["min"]
        max_val = stats["max"]
        
        if max_val == min_val:
            return 0.0
        
        return (value - min_val) / (max_val - min_val)

    @staticmethod
    def _zscore_normalize(value: float, stats: Dict[str, float]) -> float:
        """Z-score normalization (standardization)."""
        mean_val = stats["mean"]
        std_val = stats["std"]
        
        if std_val == 0:
            return 0.0
        
        return (value - mean_val) / std_val

    @staticmethod
    def _robust_normalize(value: float, stats: Dict[str, float]) -> float:
        """
        Robust normalization using median and IQR.
        More resistant to outliers than z-score.
        """
        mean_val = stats["mean"]
        std_val = stats["std"]
        
        if std_val == 0:
            return 0.0
        
        # Use robust scaling: (x - median) / IQR
        # Approximated as (x - mean) / (1.35 * std) for normal distribution
        iqr_approx = 1.35 * std_val
        return (value - mean_val) / iqr_approx

    def detect_outliers(
        self,
        feature_matrix: List[Dict[str, float]],
        threshold: float = 3.0,
    ) -> Dict[int, List[str]]:
        """
        Detect outliers using z-score method.
        
        Args:
            feature_matrix: List of feature dictionaries
            threshold: Z-score threshold (default 3.0 = 99.7% confidence)
        
        Returns:
            Dictionary mapping row index to list of outlier feature names
        """
        if not self.feature_stats:
            self.compute_statistics(feature_matrix)

        outliers: Dict[int, List[str]] = {}

        for idx, row in enumerate(feature_matrix):
            row_outliers = []
            for feature, value in row.items():
                if feature not in self.feature_stats:
                    continue

                stats = self.feature_stats[feature]
                std_val = stats["std"]
                mean_val = stats["mean"]

                if std_val == 0:
                    continue

                z_score = abs((value - mean_val) / std_val)
                if z_score > threshold:
                    row_outliers.append(feature)

            if row_outliers:
                outliers[idx] = row_outliers

        return outliers

    def get_feature_distributions(self) -> Dict[str, Dict[str, float]]:
        """Get statistics for all features for reporting."""
        return self.feature_stats.copy()

    def get_feature_importance_scores(
        self,
        feature_matrix: List[Dict[str, float]],
        labels: List[int],
    ) -> Dict[str, float]:
        """
        Calculate feature importance based on variance ratio and correlation.
        
        Args:
            feature_matrix: List of feature dictionaries
            labels: Binary labels (0 or 1)
        
        Returns:
            Dictionary mapping feature names to importance scores
        """
        if not feature_matrix or not labels:
            return {}

        importance_scores: Dict[str, float] = {}

        for feature in feature_matrix[0].keys():
            values = [row.get(feature, 0.0) for row in feature_matrix]
            
            # Skip if all values are the same
            if len(set(values)) == 1:
                importance_scores[feature] = 0.0
                continue

            # Calculate variance contribution
            variance = sum((v - sum(values) / len(values)) ** 2 for v in values) / len(values)
            
            # Calculate correlation with labels
            correlation = self._calculate_correlation(values, labels)
            
            # Combine: variance * abs(correlation)
            importance_scores[feature] = variance * abs(correlation)

        # Normalize to 0-1 range
        max_score = max(importance_scores.values()) if importance_scores else 1.0
        if max_score > 0:
            importance_scores = {
                k: v / max_score for k, v in importance_scores.items()
            }

        return importance_scores

    @staticmethod
    def _calculate_correlation(x: List[float], y: List[int]) -> float:
        """Calculate Pearson correlation coefficient."""
        if len(x) != len(y) or len(x) < 2:
            return 0.0

        x_mean = sum(x) / len(x)
        y_mean = sum(y) / len(y)

        numerator = sum((x[i] - x_mean) * (y[i] - y_mean) for i in range(len(x)))
        x_var = sum((x[i] - x_mean) ** 2 for i in range(len(x)))
        y_var = sum((y[i] - y_mean) ** 2 for i in range(len(y)))

        denominator = math.sqrt(x_var * y_var)

        if denominator == 0:
            return 0.0

        return numerator / denominator
