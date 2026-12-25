import json

from src.detector.validator import EventValidator


def valid_event():
    return {
        "event_id": "evt-test-1",
        "event_name": "ApiCall",
        "event_source": "test.example",
        "timestamp": "2026-01-15T10:00:00Z",
        "user_identity": {"username": "user@example.test"},
        "source_ip": "192.0.2.1",
        "resource": {"resource_id": "r-1", "resource_type": "Compute"},
    }


def test_valid_event_passes_validation():
    result = EventValidator().validate(valid_event())
    assert result.is_valid
    assert result.event == valid_event()


def test_missing_required_fields_are_reported():
    result = EventValidator().validate({"event_id": "evt-only"})
    assert not result.is_valid
    assert any("event_name" in error for error in result.errors)
    assert any("resource." in error for error in result.errors)


def test_malformed_json_and_invalid_field_types_are_reported():
    validator = EventValidator()
    assert not validator.validate_json("{not-json").is_valid
    event = valid_event()
    event["source_ip"] = "999.1.1.1"
    event["user_identity"] = 42
    event["timestamp"] = "yesterday"
    result = validator.validate(event)
    assert not result.is_valid
    assert any("source_ip" in error for error in result.errors)
    assert any("user_identity" in error for error in result.errors)
    assert any("timestamp" in error for error in result.errors)
    assert not validator.validate_json(json.dumps([])).is_valid
