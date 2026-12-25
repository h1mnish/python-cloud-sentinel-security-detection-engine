# Cloud Sentinel

Cloud Sentinel is a local, Python 3.11+ security event detection engine. It validates normalized JSON events, evaluates YAML-configured detection rules, calculates a bounded risk score, and writes structured JSON alerts. It runs without a cloud account or network access.

> The included events are synthetic examples. Cloud Sentinel currently analyzes local event files only; it does not connect to AWS or any other cloud provider.

## Problem statement

Security teams need a repeatable way to triage event records and turn suspicious activity into actionable, consistently formatted alerts. Cloud Sentinel demonstrates that workflow in a small, configurable local application.

## Features

- Validates required event fields, ISO-8601 timezone-aware timestamps, identity/resource structures, and IPv4/IPv6 source addresses.
- Uses readable YAML rules for unusual API activity, repeated failed logins, suspicious logins, public security-group ingress, and unauthorized IAM activity.
- Classifies normal and suspicious events, explains findings, and scores risk from 0 to 100.
- Generates uniquely named JSON alerts only when one or more rules match.
- Logs processing events locally and reports useful CLI errors for invalid input.

## Architecture and workflow

`main.py` reads an event file and invokes `DetectionEngine`. The engine validates the event, passes valid events to `EventAnalyzer` and `RuleManager`, then gives the analysis to `RiskScorer`. Suspicious events are serialized by `AlertGenerator` into the configured alerts directory. Normal events receive a zero score and no alert.

Rules use `event_names`, a `match` mode (`all` or `any`), and a list of field conditions. Dotted condition paths access nested JSON, such as `change.cidr`. Supported operators are `equals`, `not_equals`, `greater_than`, `greater_than_or_equal`, `less_than`, `less_than_or_equal`, `in`, `contains`, and `exists`. Each rule defines its base score and descriptive severity. The final severity is determined by the configured score thresholds.

## Project structure

```text
cloud-sentinel/
├── config/                 # Runtime settings and detection rule YAML
├── src/detector/           # Validator, rule manager, analyzer, scorer, alerts, engine
├── samples/                # Synthetic normalized event examples
├── tests/                  # pytest behavior tests
├── alerts/                 # Generated JSON alerts (ignored by Git)
├── logs/                   # Runtime log file (ignored by Git)
├── main.py                 # CLI entry point
├── requirements.txt
└── README.md
```

## Installation

From the project directory, create and activate a virtual environment on Windows:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Usage

Analyze a sample event:

```powershell
python main.py --file samples/unusual_api_activity.json
```

Run the normal-event example (it produces no alert):

```powershell
python main.py --file samples/normal_event.json
```

The CLI accepts optional configuration paths:

```powershell
python main.py --file samples/suspicious_login.json --settings config/settings.yaml --rules config/rules.yaml
```

Generated alerts are written to `alerts/` by default, and processing logs to `logs/cloud-sentinel.log`. Relative configured output paths are resolved relative to the project root (the parent directory of the selected settings file).

Example detection summary:

```text
[INFO] Detection rule matched: API-001 - Unusual API activity
[INFO] Risk score calculated: 45/100
[ALERT] Severity classified: MEDIUM
[INFO] Security alert generated.
```

An alert includes its UUID, event ID and name, UTC detection time, severity, risk score and explanation, detection reasons, matched rule details, source IP, user identity, and resource.

## Testing

```powershell
python -m pytest -q
```

The tests exercise validation errors, configured rule matching, normal-event suppression, severity boundaries, and real alert JSON persistence in temporary directories.

## Limitations

- Input is a normalized local JSON event; there are no cloud SDKs, cloud APIs, event streams, or AWS integrations.
- Cross-event correlation is not persisted. Repeated failed-login rules use the event's `failed_login_count` value, which an upstream collector or preprocessor must supply.
- “Unusual” API behavior and login novelty rely on explicit event indicators (`unusual_api_activity`, `new_device`, and `new_location`); the engine does not learn baselines.
- Rules are evaluated for one event at a time; rule conditions are intentionally limited to the documented operators.

## Future improvements

Possible extensions include provider-specific event adapters, persistent identity and behavior baselines, cross-event correlation, rule versioning, alert delivery integrations, and richer schema validation. These are future work and are not implemented here.
