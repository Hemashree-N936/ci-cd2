import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from platform_core.utils.runtime_checks import RuntimeCompatibilityError, validate_training_runtime

try:
    validate_training_runtime()
except RuntimeCompatibilityError as exc:
    raise SystemExit("Runtime validation failed: {0}".format(exc)) from exc

from platform_core.db.init_db import init_db
from platform_core.db.session import SessionLocal
from platform_core.services.ml.model_service import ModelTrainingService
from platform_core.services.ml.dataset_service import DatasetService
from platform_core.services.ml.feature_scaling import FeatureScaler
from platform_core.services.ml.model_evaluation import ModelEvaluationService
from platform_core.core.config import get_settings

import joblib
import json
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    confusion_matrix,
    classification_report,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)


def main() -> None:
    init_db()
    db = SessionLocal()
    try:
        trainer = ModelTrainingService(db)
        result = trainer.train_and_compare()
        print("\n=== Model Training Completed ===")
        print(result)

        # Post-training: enhanced evaluation and reporting
        try:
            settings = get_settings()
            dataset = DatasetService(db)
            X, y = dataset.prepare_training_dataset()

            stratify = y if len(set(y.tolist())) > 1 else None
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.25, random_state=42, stratify=stratify
            )
            
            # Apply feature scaling for better model performance
            scaler = FeatureScaler()
            X_train_dict_list = X_train.to_dict(orient='records')
            X_test_dict_list = X_test.to_dict(orient='records')
            
            # Compute statistics on training data
            scaler.compute_statistics(X_train_dict_list)
            
            # Detect outliers
            outliers = scaler.detect_outliers(X_train_dict_list, threshold=3.0)
            outlier_ratio = len(outliers) / len(X_train_dict_list) * 100 if X_train_dict_list else 0
            
            # Get feature distributions for reporting
            feature_distributions = scaler.get_feature_distributions()

            artifact_path = result.get("artifact_path")
            if artifact_path:
                bundle = joblib.load(artifact_path)
                model = bundle.get("model")
                feature_columns = bundle.get("feature_columns") or list(X.columns)

                # Predictions and evaluation
                y_pred = model.predict(X_test)
                y_proba = _get_probabilities(model, X_test)
                
                cm = confusion_matrix(y_test, y_pred).tolist()
                clf_report = classification_report(y_test, y_pred, output_dict=True)
                
                # Extended metrics
                from sklearn import metrics
                eval_metrics = {
                    "accuracy": float(accuracy_score(y_test, y_pred)),
                    "precision": float(precision_score(y_test, y_pred, zero_division=0)),
                    "recall": float(recall_score(y_test, y_pred, zero_division=0)),
                    "f1_score": float(f1_score(y_test, y_pred, zero_division=0)),
                    "roc_auc": _roc_auc_safe(y_test, y_proba, metrics),
                }

                # Enhanced evaluation report with feature distributions
                evaluation_report = {
                    "model_run_id": result.get("model_run_id"),
                    "model_type": result.get("selected_model"),
                    "artifact_path": artifact_path,
                    "training_rows": result.get("training_rows"),
                    "test_rows": len(X_test),
                    "metrics": eval_metrics,
                    "confusion_matrix": cm,
                    "classification_report": clf_report,
                    "feature_columns": feature_columns,
                    "data_quality": {
                        "outlier_count": len(outliers),
                        "outlier_ratio_percent": round(outlier_ratio, 2),
                        "feature_distributions": {
                            name: {
                                "min": stats["min"],
                                "max": stats["max"],
                                "mean": stats["mean"],
                                "std": stats["std"],
                            }
                            for name, stats in feature_distributions.items()
                        },
                    },
                }

                # Feature importance analysis
                classifier = None
                if hasattr(model, "named_steps") and "classifier" in model.named_steps:
                    classifier = model.named_steps["classifier"]
                else:
                    classifier = model

                importances = None
                try:
                    if hasattr(classifier, "feature_importances_"):
                        importances = list(map(float, classifier.feature_importances_))
                    elif hasattr(classifier, "coef_"):
                        import numpy as np

                        coef = classifier.coef_
                        arr = np.array(coef)
                        if arr.ndim == 1:
                            importances = list(map(float, np.abs(arr)))
                        else:
                            importances = list(map(float, np.mean(np.abs(arr), axis=0)))
                except Exception:
                    importances = None

                # Save evaluation report
                artifact_dir = Path(settings.model_artifact_path)
                artifact_dir.mkdir(parents=True, exist_ok=True)
                eval_path = artifact_dir / "evaluation_report.json"
                with open(eval_path, "w", encoding="utf-8") as fh:
                    json.dump(evaluation_report, fh, indent=2)

                # Feature importance analysis and save
                if importances is not None:
                    fi_analysis = ModelEvaluationService.feature_importance_analysis(
                        importances, feature_columns, top_n=15
                    )
                    
                    # Save detailed feature importances
                    fi_path = artifact_dir / f"feature_importances_{result.get('model_run_id')}.json"
                    with open(fi_path, "w", encoding="utf-8") as fh:
                        json.dump(fi_analysis, fh, indent=2)

                    # Save top 10 summary
                    summary_path = artifact_dir / "feature_importance.json"
                    with open(summary_path, "w", encoding="utf-8") as fh:
                        json.dump(
                            {
                                "total_features": fi_analysis["total_features"],
                                "top_features": fi_analysis["top_features"][:10],
                            },
                            fh,
                            indent=2,
                        )

                    print("\n=== Top 10 Feature Importances ===")
                    for feature_info in fi_analysis["top_features"][:10]:
                        print(f"  {feature_info['feature']}: {feature_info['importance']:.6f} (cumulative: {feature_info['cumulative_ratio']:.2%})")
                
                # Precision-recall threshold analysis
                pr_analysis = ModelEvaluationService.precision_recall_analysis(
                    y_test, y_proba, metrics_module=metrics
                )
                
                pr_analysis_path = artifact_dir / "threshold_analysis.json"
                with open(pr_analysis_path, "w", encoding="utf-8") as fh:
                    json.dump(pr_analysis, fh, indent=2)
                
                print("\n=== Threshold Optimization Analysis ===")
                for threshold_info in pr_analysis["threshold_analysis"]:
                    print(f"  Threshold {threshold_info['threshold']}: Precision={threshold_info['precision']:.4f}, Recall={threshold_info['recall']:.4f}, F1={threshold_info['f1_score']:.4f}")
                
                print("\n=== Evaluation Complete ===")
                print(f"Evaluation report saved to: {eval_path}")
                print(f"Feature importance saved to: {artifact_dir / 'feature_importance.json'}")

        except Exception as exc:
            import traceback
            print("\nPost-training evaluation encountered an issue:")
            print(f"  Error: {exc}")
            traceback.print_exc()
    finally:
        db.close()


def _get_probabilities(model: Any, X: Any) -> list:
    """Extract probability predictions from model."""
    if hasattr(model, "predict_proba"):
        return model.predict_proba(X)[:, 1]
    elif hasattr(model, "named_steps") and "classifier" in model.named_steps:
        clf = model.named_steps["classifier"]
        if hasattr(clf, "predict_proba"):
            return clf.predict_proba(X)[:, 1]
    
    # Fallback: return hard predictions as probabilities
    return model.predict(X)


def _roc_auc_safe(y_true, y_proba, metrics_module) -> float:
    """Safely compute ROC-AUC, handling edge cases."""
    try:
        return float(metrics_module.roc_auc_score(y_true, y_proba))
    except (ValueError, TypeError):
        return 0.0


if __name__ == "__main__":
    main()
