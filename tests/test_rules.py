from pathlib import Path

from src.detector.rules import RuleManager


ROOT = Path(__file__).resolve().parents[1]


def test_configured_rules_load_and_match_api_event():
    manager = RuleManager(ROOT / "config" / "rules.yaml")
    event = {
        "event_name": "ApiCall",
        "unusual_api_activity": True,
    }
    matches = manager.match_event(event)
    assert [rule.rule_id for rule in matches] == ["API-001"]


def test_security_group_rule_requires_public_ingress():
    manager = RuleManager(ROOT / "config" / "rules.yaml")
    event = {
        "event_name": "AuthorizeSecurityGroupIngress",
        "change": {"direction": "ingress", "cidr": "10.0.0.0/8"},
    }
    assert manager.match_event(event) == []
