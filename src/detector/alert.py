"""Structured security alert creation and persistence."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analyzer import AnalysisResult
from .risk_scorer import RiskAssessment


class AlertGenerator:
    """Create JSON alerts and save them using collision-resistant filenames."""

    def __init__(self, output_directory: str | Path):
        self.output_directory = Path(output_directory)

    def generate(
        self, event: dict[str, Any], analysis: AnalysisResult, assessment: RiskAssessment
    ) -> dict[str, Any]:
        """Build an alert document from an event and its detection results."""
        return {
            "alert_id": str(uuid.uuid4()),
            "event_id": event["event_id"],
            "event_name": event["event_name"],
            "detection_timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": assessment.severity,
            "risk_score": assessment.risk_score,
            "detection_reason": list(analysis.detection_reasons),
            "risk_explanation": assessment.explanation,
            "matched_rules": [
                {
                    "rule_id": rule.rule_id,
                    "rule_name": rule.name,
                    "description": rule.description,
                    "base_risk_score": rule.base_risk_score,
                }
                for rule in assessment.matched_rules
            ],
            "source_ip": event["source_ip"],
            "user_identity": event["user_identity"],
            "resource": event["resource"],
        }

    def save(self, alert: dict[str, Any]) -> Path:
        """Persist an alert as indented UTF-8 JSON and return its path."""
        self.output_directory.mkdir(parents=True, exist_ok=True)
        filename = f"alert-{alert['alert_id']}.json"
        path = self.output_directory / filename
        with path.open("x", encoding="utf-8") as file:
            json.dump(alert, file, indent=2, ensure_ascii=False)
            file.write("\n")
        return path
