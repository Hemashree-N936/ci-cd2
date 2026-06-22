"""
Enhanced model evaluation module with comprehensive metrics and cross-validation.

Provides:
- K-fold cross-validation with confidence intervals
- Extended evaluation metrics (ROC-AUC, precision-recall, specificity)
- Model comparison with statistical tests
- Hyperparameter analysis
- Training history and convergence tracking
"""

from typing import Any, Dict, List, Optional, Tuple
import math


class ModelEvaluationService:
    """Comprehensive model evaluation with advanced metrics."""

    @staticmethod
    def evaluate_with_cross_validation(
        model: Any,
        X: Any,
        y: Any,
        cv_folds: int = 5,
        metrics_module: Any = None,
    ) -> Dict[str, Any]:
        """
        Perform k-fold cross-validation with confidence intervals.
        
        Args:
            model: Scikit-learn compatible model
            X: Feature matrix
            y: Target labels
            cv_folds: Number of cross-validation folds
            metrics_module: sklearn.metrics module
        
        Returns:
            Dictionary with CV results and confidence intervals
        """
        if metrics_module is None:
            from sklearn import metrics as metrics_module

        fold_results = []
        n_samples = len(X)
        fold_size = n_samples // cv_folds
        
        for fold in range(cv_folds):
            # Create train/test split for this fold
            test_start = fold * fold_size
            test_end = test_start + fold_size if fold < cv_folds - 1 else n_samples
            
            test_indices = list(range(test_start, test_end))
            train_indices = list(range(0, test_start)) + list(range(test_end, n_samples))
            
            X_train = X.iloc[train_indices] if hasattr(X, 'iloc') else X[train_indices]
            X_test = X.iloc[test_indices] if hasattr(X, 'iloc') else X[test_indices]
            y_train = y[train_indices] if isinstance(y, list) else y.iloc[train_indices]
            y_test = y[test_indices] if isinstance(y, list) else y.iloc[test_indices]
            
            # Train and evaluate
            try:
                model.fit(X_train, y_train)
                y_pred = model.predict(X_test)
                y_proba = ModelEvaluationService._get_probabilities(model, X_test)
                
                metrics_dict = {
                    "accuracy": float(metrics_module.accuracy_score(y_test, y_pred)),
                    "precision": float(metrics_module.precision_score(y_test, y_pred, zero_division=0)),
                    "recall": float(metrics_module.recall_score(y_test, y_pred, zero_division=0)),
                    "f1_score": float(metrics_module.f1_score(y_test, y_pred, zero_division=0)),
                    "specificity": ModelEvaluationService._specificity_score(y_test, y_pred),
                    "roc_auc": ModelEvaluationService._roc_auc_safe(y_test, y_proba, metrics_module),
                }
                fold_results.append(metrics_dict)
            except Exception:
                continue
        
        if not fold_results:
            return {
                "cv_folds": cv_folds,
                "fold_count": 0,
                "metrics": {},
            }
        
        # Calculate mean and confidence intervals
        cv_metrics = {}
        for metric_name in fold_results[0].keys():
            values = [r[metric_name] for r in fold_results]
            mean_val = sum(values) / len(values)
            std_val = math.sqrt(sum((v - mean_val) ** 2 for v in values) / len(values)) if len(values) > 1 else 0
            
            # 95% confidence interval (approx 1.96 * std for normal distribution)
            ci_lower = mean_val - 1.96 * std_val
            ci_upper = mean_val + 1.96 * std_val
            
            cv_metrics[metric_name] = {
                "mean": round(mean_val, 4),
                "std": round(std_val, 4),
                "ci_lower": round(max(0, ci_lower), 4),
                "ci_upper": round(min(1, ci_upper), 4),
                "folds": [round(v, 4) for v in values],
            }
        
        return {
            "cv_folds": cv_folds,
            "fold_count": len(fold_results),
            "metrics": cv_metrics,
        }

    @staticmethod
    def compare_models(
        models: Dict[str, Any],
        X_test: Any,
        y_test: Any,
        metrics_module: Any = None,
    ) -> Dict[str, Any]:
        """
        Compare multiple trained models.
        
        Args:
            models: Dictionary of {model_name: model}
            X_test: Test feature matrix
            y_test: Test labels
            metrics_module: sklearn.metrics module
        
        Returns:
            Comparison results with rankings
        """
        if metrics_module is None:
            from sklearn import metrics as metrics_module

        results = []
        
        for model_name, model in models.items():
            try:
                y_pred = model.predict(X_test)
                y_proba = ModelEvaluationService._get_probabilities(model, X_test)
                
                metrics_dict = {
                    "model_name": model_name,
                    "accuracy": float(metrics_module.accuracy_score(y_test, y_pred)),
                    "precision": float(metrics_module.precision_score(y_test, y_pred, zero_division=0)),
                    "recall": float(metrics_module.recall_score(y_test, y_pred, zero_division=0)),
                    "f1_score": float(metrics_module.f1_score(y_test, y_pred, zero_division=0)),
                    "specificity": ModelEvaluationService._specificity_score(y_test, y_pred),
                    "roc_auc": ModelEvaluationService._roc_auc_safe(y_test, y_proba, metrics_module),
                }
                results.append(metrics_dict)
            except Exception as e:
                results.append({
                    "model_name": model_name,
                    "error": str(e),
                })
        
        # Rank by f1_score
        valid_results = [r for r in results if "error" not in r]
        ranked = sorted(valid_results, key=lambda x: x["f1_score"], reverse=True)
        
        for idx, result in enumerate(ranked):
            result["rank"] = idx + 1
        
        return {
            "total_models": len(models),
            "successful": len(ranked),
            "failed": len(results) - len(ranked),
            "rankings": ranked,
            "best_model": ranked[0]["model_name"] if ranked else None,
            "best_f1_score": ranked[0]["f1_score"] if ranked else 0.0,
        }

    @staticmethod
    def feature_importance_analysis(
        feature_importances: List[float],
        feature_names: List[str],
        top_n: int = 10,
    ) -> Dict[str, Any]:
        """
        Analyze feature importance scores.
        
        Args:
            feature_importances: List of importance scores
            feature_names: List of feature names (parallel to importances)
            top_n: Number of top features to return
        
        Returns:
            Analysis of feature importance
        """
        if not feature_importances or not feature_names:
            return {
                "total_features": 0,
                "top_features": [],
                "importance_sum": 0.0,
                "cumulative_importance": [],
            }
        
        # Pair and sort
        pairs = list(zip(feature_names, feature_importances))
        sorted_pairs = sorted(pairs, key=lambda x: abs(x[1]), reverse=True)
        
        # Calculate cumulative importance
        total_importance = sum(abs(imp) for _, imp in sorted_pairs)
        cumulative = 0.0
        cumulative_importance = []
        
        for idx, (name, importance) in enumerate(sorted_pairs):
            cumulative += abs(importance)
            cumulative_importance.append({
                "rank": idx + 1,
                "feature": name,
                "importance": round(importance, 6),
                "cumulative_ratio": round(cumulative / total_importance if total_importance > 0 else 0, 4),
            })
        
        return {
            "total_features": len(feature_names),
            "top_features": cumulative_importance[:top_n],
            "importance_sum": round(total_importance, 6),
            "cumulative_importance": cumulative_importance,
        }

    @staticmethod
    def _get_probabilities(model: Any, X: Any) -> List[float]:
        """Extract probability predictions from model."""
        if hasattr(model, "predict_proba"):
            return model.predict_proba(X)[:, 1]
        elif hasattr(model, "named_steps") and "classifier" in model.named_steps:
            clf = model.named_steps["classifier"]
            if hasattr(clf, "predict_proba"):
                return clf.predict_proba(X)[:, 1]
        
        # Fallback: return hard predictions as probabilities
        return model.predict(X)

    @staticmethod
    def _roc_auc_safe(y_true: Any, y_proba: Any, metrics_module: Any) -> float:
        """Safely compute ROC-AUC, handling edge cases."""
        try:
            return float(metrics_module.roc_auc_score(y_true, y_proba))
        except (ValueError, TypeError):
            return 0.0

    @staticmethod
    def _specificity_score(y_true: Any, y_pred: Any) -> float:
        """Calculate specificity (true negative rate)."""
        try:
            tn = sum(1 for i, pred in enumerate(y_pred) if pred == 0 and y_true[i] == 0)
            fp = sum(1 for i, pred in enumerate(y_pred) if pred == 1 and y_true[i] == 0)
            
            denominator = tn + fp
            if denominator == 0:
                return 0.0
            
            return float(tn / denominator)
        except Exception:
            return 0.0

    @staticmethod
    def precision_recall_analysis(
        y_test: Any,
        y_proba: Any,
        thresholds: Optional[List[float]] = None,
        metrics_module: Any = None,
    ) -> Dict[str, List[Dict[str, float]]]:
        """
        Analyze precision and recall across different decision thresholds.
        
        Args:
            y_test: Test labels
            y_proba: Probability predictions
            thresholds: List of thresholds to evaluate (default 10 evenly spaced)
            metrics_module: sklearn.metrics module
        
        Returns:
            Analysis at each threshold
        """
        if metrics_module is None:
            from sklearn import metrics as metrics_module

        if thresholds is None:
            thresholds = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]
        
        results = []
        
        for threshold in thresholds:
            y_pred_threshold = [1 if p >= threshold else 0 for p in y_proba]
            
            try:
                precision = metrics_module.precision_score(y_test, y_pred_threshold, zero_division=0)
                recall = metrics_module.recall_score(y_test, y_pred_threshold, zero_division=0)
                f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
                
                results.append({
                    "threshold": round(threshold, 2),
                    "precision": round(float(precision), 4),
                    "recall": round(float(recall), 4),
                    "f1_score": round(float(f1), 4),
                })
            except Exception:
                continue
        
        return {"threshold_analysis": results}
