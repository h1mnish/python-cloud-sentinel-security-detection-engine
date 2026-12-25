"""Orchestration for the Cloud Sentinel event detection pipeline."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from .alert import AlertGenerator
from .analyzer import EventAnalyzer
from .risk_scorer import RiskScorer
from .rules import RuleManager
from .validator import EventValidator


class DetectionEngine:
    """Coordinate validation, analysis, scoring, alerts, and logging."""

    def __init__(
        self,
        settings_path: str | Path = "config/settings.yaml",
        rules_path: str | Path = "config/rules.yaml",
    ):
        self.settings_path = Path(settings_path)
        self.rules_path = Path(rules_path)
        self.settings = self._load_settings()
        self.logger = self._configure_logging()
        rule_manager = RuleManager(self.rules_path)
        self.validator = EventValidator()
        self.analyzer = EventAnalyzer(rule_manager)
        risk_config = self.settings.get("risk_scoring", {})
        self.risk_scorer = RiskScorer(
            risk_config.get("severity_thresholds"),
            risk_config.get("max_score", 100),
        )
        self.alert_generator = AlertGenerator(self._configured_path(
            self.settings.get("alerts", {}).get("directory", "alerts")
        ))

    def _load_settings(self) -> dict[str, Any]:
        try:
            with self.settings_path.open("r", encoding="utf-8") as file:
                settings = yaml.safe_load(file)
        except OSError as exc:
            raise ValueError(f"Unable to read settings file '{self.settings_path}': {exc}") from exc
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML in settings file: {exc}") from exc
        if not isinstance(settings, dict):
            raise ValueError("Settings configuration must be a YAML object.")
        for section_name in ("logging", "alerts", "risk_scoring"):
            section = settings.get(section_name, {})
            if not isinstance(section, dict):
                raise ValueError(f"Settings section '{section_name}' must be a YAML object.")
        logging_settings = settings.get("logging", {})
        level = logging_settings.get("level", "INFO")
        if not isinstance(level, str) or level.upper() not in {
            "CRITICAL",
            "ERROR",
            "WARNING",
            "INFO",
            "DEBUG",
        }:
            raise ValueError("Logging level must be CRITICAL, ERROR, WARNING, INFO, or DEBUG.")
        for section_name, key, default in (
            ("logging", "directory", "logs"),
            ("alerts", "directory", "alerts"),
        ):
            value = settings.get(section_name, {}).get(key, default)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Settings value '{section_name}.{key}' must be a path string.")
        return settings

    def _configured_path(self, configured: str | Path) -> Path:
        path = Path(configured)
        if path.is_absolute():
            return path
        return self.settings_path.resolve().parent.parent / path

    def _configure_logging(self) -> logging.Logger:
        log_settings = self.settings.get("logging", {})
        log_directory = self._configured_path(log_settings.get("directory", "logs"))
        log_directory.mkdir(parents=True, exist_ok=True)
        logger = logging.getLogger("cloud_sentinel")
        logger.setLevel(getattr(logging, str(log_settings.get("level", "INFO")).upper()))
        logger.propagate = False
        log_path = log_directory / "cloud-sentinel.log"
        if not any(
            isinstance(handler, logging.FileHandler)
            and Path(handler.baseFilename) == log_path.resolve()
            for handler in logger.handlers
        ):
            handler = logging.FileHandler(log_path, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            logger.addHandler(handler)
        return logger

    def process_event(self, event: Any) -> dict[str, Any]:
        """Run the full pipeline and return a serializable processing result."""
        validation = self.validator.validate(event)
        if not validation.is_valid:
            self.logger.warning("Event validation failed: %s", "; ".join(validation.errors))
            return {
                "status": "invalid",
                "is_valid": False,
                "errors": validation.errors,
                "alert": None,
                "alert_path": None,
            }

        validated_event = validation.event
        self.logger.info("Event validation completed for %s", validated_event["event_id"])
        analysis = self.analyzer.analyze(validated_event)
        assessment = self.risk_scorer.assess(analysis)
        self.logger.info(
            "Event analyzed; matched %d rule(s), risk score %d",
            len(assessment.matched_rules),
            assessment.risk_score,
        )
        alert = None
        alert_path = None
        if analysis.is_suspicious:
            alert = self.alert_generator.generate(validated_event, analysis, assessment)
            alert_path = self.alert_generator.save(alert)
            self.logger.warning(
                "Alert %s generated with severity %s and score %d",
                alert["alert_id"],
                assessment.severity,
                assessment.risk_score,
            )

        return {
            "status": "detected" if analysis.is_suspicious else "normal",
            "is_valid": True,
            "is_suspicious": analysis.is_suspicious,
            "event_classification": analysis.event_classification,
            "risk_score": assessment.risk_score,
            "severity": assessment.severity,
            "matched_rules": [
                {"rule_id": rule.rule_id, "rule_name": rule.name}
                for rule in assessment.matched_rules
            ],
            "detection_reasons": list(analysis.detection_reasons),
            "risk_explanation": assessment.explanation,
            "alert": alert,
            "alert_path": str(alert_path) if alert_path else None,
        }
