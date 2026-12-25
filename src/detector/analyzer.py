"""Event classification and detection reason generation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .rules import DetectionRule, RuleManager


@dataclass(frozen=True)
class AnalysisResult:
    """Structured output from analyzing a validated event."""

    event_classification: str
    is_suspicious: bool
    matched_rules: tuple[DetectionRule, ...]
    detection_reasons: tuple[str, ...]
    metadata: dict[str, Any]


class EventAnalyzer:
    """Apply configured rules to validated event records."""

    def __init__(self, rule_manager: RuleManager):
        self.rule_manager = rule_manager

    def analyze(self, event: dict[str, Any]) -> AnalysisResult:
        """Classify an event, match rules, and extract useful metadata."""
        matched_rules = tuple(self.rule_manager.match_event(event))
        reasons = tuple(
            f"{rule.name}: {rule.description}" for rule in matched_rules
        )
        return AnalysisResult(
            event_classification="suspicious" if matched_rules else "normal",
            is_suspicious=bool(matched_rules),
            matched_rules=matched_rules,
            detection_reasons=reasons,
            metadata={
                "event_source": event["event_source"],
                "timestamp": event["timestamp"],
                "user_identity": event["user_identity"],
                "source_ip": event["source_ip"],
                "resource": event["resource"],
            },
        )
