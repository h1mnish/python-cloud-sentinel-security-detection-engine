"""Risk scoring and severity classification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .analyzer import AnalysisResult
from .rules import DetectionRule


@dataclass(frozen=True)
class RiskAssessment:
    """Calculated risk score, severity, and contributing rules."""

    risk_score: int
    severity: str
    matched_rules: tuple[DetectionRule, ...]
    explanation: str


class RiskScorer:
    """Calculate a bounded score using matched rule weights."""

    def __init__(
        self,
        severity_thresholds: dict[str, int] | None = None,
        max_score: int = 100,
    ):
        self.thresholds = severity_thresholds or {"medium": 40, "high": 70}
        self.max_score = max_score
        if (
            isinstance(max_score, bool)
            or not isinstance(max_score, int)
            or not 1 <= max_score <= 100
        ):
            raise ValueError("max_score must be an integer from 1 to 100.")
        if not isinstance(self.thresholds, dict):
            raise ValueError("Severity thresholds must be a mapping.")
        medium = self.thresholds.get("medium")
        high = self.thresholds.get("high")
        if (
            not isinstance(medium, int)
            or isinstance(medium, bool)
            or not isinstance(high, int)
            or isinstance(high, bool)
            or not 0 <= medium <= high <= max_score
        ):
            raise ValueError("Severity thresholds must satisfy 0 <= medium <= high <= max_score.")

    def assess(self, analysis: AnalysisResult) -> RiskAssessment:
        """Score the event using the highest matched weight plus additional signals."""
        rules = analysis.matched_rules
        if not rules:
            return RiskAssessment(0, "LOW", (), "No detection rules matched; no risk added.")

        # Independent findings raise risk, but the result is always bounded.
        score = min(self.max_score, max(rule.base_risk_score for rule in rules) + 10 * (len(rules) - 1))
        if score >= self.thresholds["high"]:
            severity = "HIGH"
        elif score >= self.thresholds["medium"]:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        contributions = ", ".join(
            f"{rule.rule_id} ({rule.base_risk_score})" for rule in rules
        )
        explanation = (
            f"Highest matched rule score with a 10-point increment per additional finding "
            f"({contributions}); capped at {self.max_score}."
        )
        return RiskAssessment(score, severity, rules, explanation)

    def assess_score(self, score: Any) -> tuple[int, str]:
        """Clamp an external numeric score and classify it (useful to callers/tests)."""
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise ValueError("Risk score must be numeric.")
        bounded = max(0, min(self.max_score, int(score)))
        if bounded >= self.thresholds["high"]:
            severity = "HIGH"
        elif bounded >= self.thresholds["medium"]:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        return bounded, severity
