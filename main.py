"""Command-line entry point for Cloud Sentinel."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.detector.engine import DetectionEngine


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Analyze a local JSON security event with Cloud Sentinel."
    )
    parser.add_argument("--file", required=True, help="Path to a JSON event file.")
    parser.add_argument(
        "--settings", default="config/settings.yaml", help="Path to settings YAML."
    )
    parser.add_argument("--rules", default="config/rules.yaml", help="Path to rules YAML.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    args = build_parser().parse_args(argv)
    event_path = Path(args.file)
    print("Cloud Sentinel - Security Detection Engine\n")
    print("[INFO] Loading configuration...")
    try:
        engine = DetectionEngine(args.settings, args.rules)
    except (ValueError, OSError) as exc:
        print(f"[ERROR] Configuration error: {exc}", file=sys.stderr)
        return 2

    if not event_path.is_file():
        print(f"[ERROR] Event file does not exist or is not a file: {event_path}", file=sys.stderr)
        return 2
    try:
        with event_path.open("r", encoding="utf-8") as file:
            event = json.load(file)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f"[ERROR] Unable to read valid JSON from '{event_path}': {exc}", file=sys.stderr)
        return 2

    print("[INFO] Security event received.")
    result = engine.process_event(event)
    if not result["is_valid"]:
        print("[ERROR] Event validation failed:")
        for error in result["errors"]:
            print(f"  - {error}")
        return 2

    print("[INFO] Event validation completed.")
    print("[INFO] Event analysis started.")
    if result["matched_rules"]:
        for rule in result["matched_rules"]:
            print(f"[INFO] Detection rule matched: {rule['rule_id']} - {rule['rule_name']}")
    else:
        print("[INFO] No detection rules matched.")
    print(f"[INFO] Risk score calculated: {result['risk_score']}/100")

    if result["is_suspicious"]:
        print(f"[ALERT] Severity classified: {result['severity']}")
        print("[INFO] Security alert generated.")
        print(f"[INFO] Alert saved successfully: {result['alert_path']}")
        return 0

    print("[INFO] Event classified as normal; no alert generated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
