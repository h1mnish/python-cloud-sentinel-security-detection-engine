"""YAML-configured detection rule loading and matching."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class RuleConfigurationError(ValueError):
    """Raised when a detection rule file is missing or malformed."""


@dataclass(frozen=True)
class DetectionRule:
    """A rule definition loaded from YAML."""

    rule_id: str
    name: str
    description: str
    event_names: tuple[str, ...]
    match: str
    conditions: tuple[dict[str, Any], ...]
    base_risk_score: int
    severity: str


class RuleManager:
    """Load configured rules and evaluate their declarative conditions."""

    OPERATORS = {
        "equals",
        "not_equals",
        "greater_than",
        "greater_than_or_equal",
        "less_than",
        "less_than_or_equal",
        "in",
        "contains",
        "exists",
    }

    def __init__(self, rules_path: str | Path):
        self.rules_path = Path(rules_path)
        self.rules = self._load_rules()

    def _load_rules(self) -> tuple[DetectionRule, ...]:
        try:
            with self.rules_path.open("r", encoding="utf-8") as file:
                config = yaml.safe_load(file)
        except OSError as exc:
            raise RuleConfigurationError(
                f"Unable to read rules file '{self.rules_path}': {exc}"
            ) from exc
        except yaml.YAMLError as exc:
            raise RuleConfigurationError(f"Invalid YAML in rules file: {exc}") from exc

        if not isinstance(config, dict) or not isinstance(config.get("rules"), list):
            raise RuleConfigurationError("Rules configuration must contain a 'rules' list.")

        rules: list[DetectionRule] = []
        seen_ids: set[str] = set()
        for index, item in enumerate(config["rules"]):
            prefix = f"Rule at index {index}"
            if not isinstance(item, dict):
                raise RuleConfigurationError(f"{prefix} must be a YAML object.")
            required = (
                "id",
                "name",
                "description",
                "event_names",
                "match",
                "conditions",
                "base_risk_score",
                "severity",
            )
            missing = [key for key in required if key not in item]
            if missing:
                raise RuleConfigurationError(
                    f"{prefix} is missing required values: {', '.join(missing)}."
                )
            if not all(isinstance(item[key], str) and item[key].strip() for key in (
                "id", "name", "description", "severity"
            )):
                raise RuleConfigurationError(f"{prefix} has invalid text fields.")
            if item["id"] in seen_ids:
                raise RuleConfigurationError(f"Duplicate rule ID: {item['id']}.")
            seen_ids.add(item["id"])
            if not isinstance(item["event_names"], list) or not item["event_names"] or not all(
                isinstance(name, str) and name for name in item["event_names"]
            ):
                raise RuleConfigurationError(f"{prefix} must have non-empty event_names.")
            if item["match"] not in ("all", "any"):
                raise RuleConfigurationError(f"{prefix} match must be 'all' or 'any'.")
            if not isinstance(item["conditions"], list) or not item["conditions"]:
                raise RuleConfigurationError(f"{prefix} must have at least one condition.")
            for condition in item["conditions"]:
                if (
                    not isinstance(condition, dict)
                    or not isinstance(condition.get("field"), str)
                    or condition.get("operator") not in self.OPERATORS
                ):
                    raise RuleConfigurationError(f"{prefix} contains an invalid condition.")
            score = item["base_risk_score"]
            if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
                raise RuleConfigurationError(f"{prefix} base_risk_score must be from 0 to 100.")
            if item["severity"].upper() not in ("LOW", "MEDIUM", "HIGH"):
                raise RuleConfigurationError(f"{prefix} severity must be LOW, MEDIUM, or HIGH.")

            rules.append(
                DetectionRule(
                    rule_id=item["id"],
                    name=item["name"],
                    description=item["description"],
                    event_names=tuple(item["event_names"]),
                    match=item["match"],
                    conditions=tuple(item["conditions"]),
                    base_risk_score=score,
                    severity=item["severity"].upper(),
                )
            )
        return tuple(rules)

    @staticmethod
    def _get_value(event: dict[str, Any], path: str) -> tuple[bool, Any]:
        value: Any = event
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                return False, None
            value = value[part]
        return True, value

    @classmethod
    def _condition_matches(cls, event: dict[str, Any], condition: dict[str, Any]) -> bool:
        exists, actual = cls._get_value(event, condition["field"])
        operator = condition["operator"]
        expected = condition.get("value")
        if operator == "exists":
            return exists is bool(expected)
        if not exists:
            return False
        try:
            if operator == "equals":
                return actual == expected
            if operator == "not_equals":
                return actual != expected
            if operator == "greater_than":
                return actual > expected
            if operator == "greater_than_or_equal":
                return actual >= expected
            if operator == "less_than":
                return actual < expected
            if operator == "less_than_or_equal":
                return actual <= expected
            if operator == "in":
                return actual in expected
            if operator == "contains":
                return expected in actual
        except (TypeError, ValueError):
            return False
        return False

    def match_event(self, event: dict[str, Any]) -> list[DetectionRule]:
        """Return rules whose event name and configured conditions match."""
        matches: list[DetectionRule] = []
        for rule in self.rules:
            if event["event_name"] not in rule.event_names:
                continue
            outcomes = [self._condition_matches(event, condition) for condition in rule.conditions]
            if (all(outcomes) if rule.match == "all" else any(outcomes)):
                matches.append(rule)
        return matches
