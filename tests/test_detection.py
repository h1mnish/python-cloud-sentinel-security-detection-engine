import json
from pathlib import Path

from src.detector.engine import DetectionEngine


ROOT = Path(__file__).resolve().parents[1]


def make_engine(tmp_path):
    config_directory = tmp_path / "config"
    config_directory.mkdir()
    settings = config_directory / "settings.yaml"
    settings.write_text(
        "logging:\n  directory: logs\n  level: INFO\n"
        "alerts:\n  directory: alerts\n"
        "risk_scoring:\n  severity_thresholds:\n    medium: 40\n    high: 70\n  max_score: 100\n",
        encoding="utf-8",
    )
    return DetectionEngine(settings, ROOT / "config" / "rules.yaml")


def sample(name):
    return json.loads((ROOT / "samples" / name).read_text(encoding="utf-8"))


def test_unusual_api_activity_is_detected(tmp_path):
    result = make_engine(tmp_path).process_event(sample("unusual_api_activity.json"))
    assert result["status"] == "detected"
    assert result["matched_rules"][0]["rule_id"] == "API-001"
    assert result["risk_score"] == 45
    assert result["severity"] == "MEDIUM"


def test_suspicious_login_is_high_risk(tmp_path):
    result = make_engine(tmp_path).process_event(sample("suspicious_login.json"))
    assert result["status"] == "detected"
    assert result["risk_score"] == 65
    assert result["severity"] == "MEDIUM"


def test_multiple_failed_logins_are_high_severity(tmp_path):
    event = sample("suspicious_login.json")
    event.update(new_device=False, new_location=False, failed_login_count=8)
    result = make_engine(tmp_path).process_event(event)
    assert result["risk_score"] == 70
    assert result["severity"] == "HIGH"
    assert result["matched_rules"][0]["rule_id"] == "AUTH-001"


def test_normal_activity_does_not_generate_alert(tmp_path):
    result = make_engine(tmp_path).process_event(sample("normal_event.json"))
    assert result["status"] == "normal"
    assert result["risk_score"] == 0
    assert result["alert"] is None
    assert result["alert_path"] is None


def test_security_group_change_detected(tmp_path):
    result = make_engine(tmp_path).process_event(sample("security_group_change.json"))
    assert result["severity"] == "HIGH"
    assert result["matched_rules"][0]["rule_id"] == "NET-001"


def test_unauthorized_iam_activity_is_detected(tmp_path):
    event = sample("normal_event.json")
    event.update(
        event_name="CreateAccessKey",
        authorized=False,
        resource={"resource_id": "user-1042", "resource_type": "IAMUser"},
    )
    result = make_engine(tmp_path).process_event(event)
    assert result["severity"] == "HIGH"
    assert result["matched_rules"][0]["rule_id"] == "IAM-001"
