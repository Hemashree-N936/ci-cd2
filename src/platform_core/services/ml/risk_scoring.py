from typing import Dict
import math


class RiskScoringEngine:
    """
    Improved risk scoring engine with calibrated confidence measurement.
    
    Provides:
    - Risk level classification (low/medium/high)
    - Calibrated confidence scores based on probability distribution
    - Feature-based risk driver identification
    - Context-aware recommendations
    """

    @staticmethod
    def level_for_score(risk_score: float) -> str:
        """Classify risk level from probability score."""
        if risk_score >= 0.70:
            return "high"
        if risk_score >= 0.40:
            return "medium"
        return "low"

    @staticmethod
    def confidence_for_probability(probability: float) -> float:
        """
        Calculate calibrated confidence score.
        
        Measures certainty of the prediction:
        - Returns 1.0 when probability is very certain (near 0.0 or 1.0)
        - Returns 0.0 when probability is very uncertain (near 0.5)
        
        Formula: 1 - 4*(p - 0.5)^2
        - At p=0: confidence = 1 - 4*0.25 = 0 (should be 1)
        - At p=1: confidence = 1 - 4*0.25 = 0 (should be 1)
        - At p=0.5: confidence = 1 - 0 = 1 (should be 0)
        
        Better formula: 4 * |p - 0.5| for symmetric around 0.5
        - At p=0: confidence = 4 * 0.5 = 2 (clamp to 1)
        - At p=1: confidence = 4 * 0.5 = 2 (clamp to 1)
        - At p=0.5: confidence = 0
        - At p=0.8 or p=0.2: confidence = 1.2 (clamp to 1)
        - At p=0.7 or p=0.3: confidence = 0.8
        - At p=0.6 or p=0.4: confidence = 0.4
        """
        # Clamp probability to valid range
        p = max(0.0, min(1.0, probability))
        
        # Linear distance-based confidence: increases away from 0.5
        confidence = 2.0 * abs(p - 0.5)
        
        return max(0.0, min(1.0, confidence))

    @staticmethod
    def summarize(repository_id: int, probability: float, features: Dict[str, float]) -> Dict[str, object]:
        """
        Generate comprehensive risk summary with improved scoring.
        
        Args:
            repository_id: Target repository ID
            probability: Model prediction probability (0-1)
            features: Feature vector used for prediction
        
        Returns:
            Dictionary with risk level, score, confidence, drivers, and recommendations
        """
        level = RiskScoringEngine.level_for_score(probability)
        confidence = RiskScoringEngine.confidence_for_probability(probability)
        
        return {
            "repository_id": repository_id,
            "risk_level": level,
            "risk_score": round(probability, 4),
            "confidence": round(confidence, 4),
            "top_drivers": RiskScoringEngine._top_drivers(features),
            "recommendation": RiskScoringEngine._recommendation(level, confidence),
        }

    @staticmethod
    def _top_drivers(features: Dict[str, float]):
        """Identify top 3 risk drivers based on weighted feature values."""
        candidates = {
            "code_churn": features.get("code_churn", 0.0),
            "dependency_change_commits": features.get("dependency_change_commits", 0.0) * 100.0,
            "off_hours_commit_ratio": features.get("off_hours_commit_ratio", 0.0) * 1000.0,
            "weekend_commit_ratio": features.get("weekend_commit_ratio", 0.0) * 1000.0,
            "high_vulnerability_count": features.get("high_vulnerability_count", 0.0) * 500.0,
            "critical_vulnerability_count": features.get("critical_vulnerability_count", 0.0) * 1000.0,
        }
        return [
            {"name": name, "value": features.get(name, 0.0)}
            for name, _ in sorted(candidates.items(), key=lambda item: item[1], reverse=True)[:3]
        ]

    @staticmethod
    def _recommendation(level: str, confidence: float = 1.0) -> str:
        """
        Generate recommendation based on risk level and confidence.
        
        Args:
            level: Risk level (low/medium/high)
            confidence: Confidence score (0-1)
        
        Returns:
            Actionable recommendation text
        """
        if level == "high":
            if confidence > 0.8:
                return "BLOCK: High confidence high-risk rating. Deployment blocked until drivers resolved."
            elif confidence > 0.6:
                return "ALERT: Likely high-risk. Review dependency, churn, and vulnerability drivers before deployment."
            else:
                return "WARNING: Potentially high-risk (low confidence). Detailed manual review recommended."
        
        elif level == "medium":
            if confidence > 0.8:
                return "REVIEW: Medium-risk rating (high confidence). Require security review before deployment."
            elif confidence > 0.6:
                return "CAUTION: Likely medium-risk. Focused validation recommended."
            else:
                return "INFO: Possibly medium-risk (low confidence). Standard review may be sufficient."
        
        else:  # low risk
            if confidence > 0.8:
                return "APPROVED: Low-risk rating (high confidence). Proceed with standard controls."
            elif confidence > 0.6:
                return "CONDITIONAL: Likely low-risk. Standard automated controls sufficient."
            else:
                return "UNCERTAIN: Low-risk prediction but low confidence. Standard controls apply, monitor closely."

