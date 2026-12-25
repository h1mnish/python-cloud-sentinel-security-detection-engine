import json

from src.detector.alert import AlertGenerator
from src.detector.analyzer import AnalysisResult
from src.detector.risk_scorer import RiskAssessment
from src.detector.rules import DetectionRule


def test_alert_is_structured_and_saved_as_valid_json(tmp_path):
    rule = DetectionRule(
        "TEST-1",
        "Test detection",
        "Test finding",
        ("ApiCall",),
        "all",
        (),
        75,
        "HIGH",
    )
    event = {
        "event_id": "evt-alert",
        "event_name": "ApiCall",
        "source_ip": "192.0.2.10",
        "user_identity": {"username": "user@example.test"},
        "resource": {"resource_id": "r-1", "resource_type": "Compute"},
    }
    analysis = AnalysisResult("suspicious", True, (rule,), ("Test finding",), {})
    assessment = RiskAssessment(75, "HIGH", (rule,), "Test score explanation")
    generator = AlertGenerator(tmp_path / "alerts")
    alert = generator.generate(event, analysis, assessment)
    path = generator.save(alert)

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["event_id"] == "evt-alert"
    assert saved["severity"] == "HIGH"
    assert saved["risk_score"] == 75
    assert saved["matched_rules"][0]["rule_id"] == "TEST-1"
    assert saved["source_ip"] == "192.0.2.10"
