"""Validation for normalized Cloud Sentinel security events."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of validating a JSON event payload."""

    is_valid: bool
    event: dict[str, Any] | None = None
    errors: list[str] = field(default_factory=list)


class EventValidator:
    """Validate event structure and core identity/network fields."""

    REQUIRED_FIELDS = (
        "event_id",
        "event_name",
        "event_source",
        "timestamp",
        "user_identity",
        "source_ip",
        "resource",
    )

    def validate_json(self, payload: str | bytes) -> ValidationResult:
        """Parse and validate a JSON string or byte sequence."""
        try:
            event = json.loads(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            return ValidationResult(False, errors=[f"Invalid JSON: {exc}"])
        return self.validate(event)

    def validate(self, event: Any) -> ValidationResult:
        """Validate a parsed event without raising on malformed input."""
        if not isinstance(event, dict):
            return ValidationResult(False, errors=["Event payload must be a JSON object."])

        errors: list[str] = []
        for field_name in self.REQUIRED_FIELDS:
            if field_name not in event:
                errors.append(f"Missing required field: {field_name}.")

        for field_name in ("event_id", "event_name", "event_source"):
            if field_name in event and (
                not isinstance(event[field_name], str) or not event[field_name].strip()
            ):
                errors.append(f"Field '{field_name}' must be a non-empty string.")

        if "timestamp" in event:
            timestamp = event["timestamp"]
            if not isinstance(timestamp, str) or not timestamp.strip():
                errors.append("Field 'timestamp' must be a non-empty ISO-8601 string.")
            else:
                try:
                    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                    if parsed.tzinfo is None or parsed.utcoffset() is None:
                        errors.append("Field 'timestamp' must include a timezone.")
                except ValueError:
                    errors.append("Field 'timestamp' is not a valid ISO-8601 timestamp.")

        if "user_identity" in event:
            identity = event["user_identity"]
            if isinstance(identity, str):
                if not identity.strip():
                    errors.append("Field 'user_identity' must not be empty.")
            elif isinstance(identity, dict):
                if not identity:
                    errors.append("Field 'user_identity' must contain identity information.")
            else:
                errors.append("Field 'user_identity' must be a string or JSON object.")

        if "source_ip" in event:
            source_ip = event["source_ip"]
            if not isinstance(source_ip, str):
                errors.append("Field 'source_ip' must be a string containing an IP address.")
            else:
                try:
                    ipaddress.ip_address(source_ip)
                except ValueError:
                    errors.append(f"Field 'source_ip' is not a valid IP address: {source_ip}.")

        if "resource" in event:
            resource = event["resource"]
            if not isinstance(resource, dict):
                errors.append("Field 'resource' must be a JSON object.")
            else:
                if not resource:
                    errors.append("Field 'resource' must contain resource information.")
                for resource_field in ("resource_id", "resource_type"):
                    if resource_field not in resource:
                        errors.append(f"Missing required field: resource.{resource_field}.")
                    elif (
                        not isinstance(resource[resource_field], str)
                        or not resource[resource_field].strip()
                    ):
                        errors.append(
                            f"Field 'resource.{resource_field}' must be a non-empty string."
                        )

        if errors:
            return ValidationResult(False, errors=errors)
        return ValidationResult(True, event=event)
