# Python Cloud Sentinel — Security Detection Engine

A Python-based security event detection engine that validates normalized events, evaluates configurable detection rules, calculates risk scores, and generates structured security alerts.

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Testing](https://img.shields.io/badge/Tests-14%20Passed-success)
![Status](https://img.shields.io/badge/Status-Active%20Development-brightgreen)
![License](https://img.shields.io/badge/License-Not%20Specified-lightgrey)

---

## Overview

Cloud Sentinel is a lightweight, local security event detection engine developed in Python.

It processes structured JSON security events, validates their contents, evaluates configurable YAML-based detection rules, and assigns a risk score to suspicious activity. When a detection rule matches, the engine generates a structured JSON alert containing the relevant event and detection information.

The project demonstrates a modular approach to security event analysis, rule-based threat detection, risk assessment, and automated alert generation.

> **Project scope:** Cloud Sentinel currently operates as a local Python application. It does not connect to AWS or other cloud providers. All included event records are synthetic examples.

## Key Features

- **Event Validation:** Validates required fields, timestamps, identity and resource structures, and IPv4/IPv6 source addresses.
- **Configurable Detection Rules:** Uses YAML configuration to define event patterns, conditions, and rule scores.
- **Security Event Detection:** Identifies suspicious logins, unusual API activity, repeated failed logins, risky security-group changes, and unauthorized IAM activity.
- **Risk Scoring:** Calculates bounded risk scores between 0 and 100.
- **Severity Classification:** Classifies findings as LOW, MEDIUM, or HIGH based on configured thresholds.
- **Automated Alert Generation:** Creates uniquely named JSON alert files when detection rules match.
- **Structured Logging:** Records local processing activity and reports useful CLI errors.
- **Automated Testing:** Includes pytest tests for validation, detection, risk scoring, rule matching, and alert generation.

## Detection Capabilities

| Detection scenario | Description |
|---|---|
| Unusual API Activity | Detects events explicitly marked as unusual API activity. |
| Repeated Failed Logins | Identifies events containing multiple failed login attempts. |
| Suspicious Login | Detects login events marked with indicators such as a new device or location. |
| Risky Security Group Changes | Identifies potentially unsafe public inbound access configurations. |
| Unauthorized IAM Activity | Detects events matching configured unauthorized IAM activity conditions. |

Detection depends on the normalized event fields and configured rules. The engine does not independently collect cloud telemetry or learn behavioral baselines.

## Risk Scoring

Cloud Sentinel assigns a risk score between 0 and 100 based on matched detection rules and configured scoring logic.

| Risk score | Severity |
|---|---|
| 0–39 | LOW |
| 40–69 | MEDIUM |
| 70–100 | HIGH |

Each generated alert includes the calculated score, severity, detection explanations, and matched rule information.

## Architecture and Workflow

```text
              Normalized JSON Event
                       |
                       v
                Event Validator
                       |
                       v
                 Detection Engine
                       |
             +---------+---------+
             |                   |
             v                   v
        Rule Manager        Event Analyzer
             |                   |
             +---------+---------+
                       |
                       v
                  Risk Scorer
                       |
                +------+------+
                |             |
             Normal        Suspicious
                |             |
                v             v
          No Alert       Alert Generator
                              |
                              v
                        JSON Alert File
```

### Main Components

| Component | Responsibility |
|---|---|
| `validator.py` | Validates incoming event structure and fields. |
| `rules.py` | Loads and evaluates YAML-configured detection rules. |
| `analyzer.py` | Analyzes event information and detection results. |
| `risk_scorer.py` | Calculates risk scores and severity classifications. |
| `alert.py` | Generates structured JSON security alerts. |
| `engine.py` | Coordinates the detection workflow. |
| `main.py` | Provides the command-line interface. |

## Project Structure

```text
cloud-sentinel/
│
├── config/
│   ├── rules.yaml
│   └── settings.yaml
│
├── samples/
│   ├── normal_event.json
│   ├── suspicious_login.json
│   ├── unusual_api_activity.json
│   └── security_group_change.json
│
├── src/
│   └── detector/
│       ├── __init__.py
│       ├── alert.py
│       ├── analyzer.py
│       ├── engine.py
│       ├── risk_scorer.py
│       ├── rules.py
│       └── validator.py
│
├── tests/
│   ├── __init__.py
│   ├── test_alerts.py
│   ├── test_detection.py
│   ├── test_risk_scoring.py
│   ├── test_rules.py
│   └── test_validation.py
│
├── alerts/
│   └── .gitkeep
│
├── logs/
│   └── .gitkeep
│
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

### Requirements

- Python 3.11 or later
- pip
- Git (optional, for cloning the repository)

### 1. Clone the repository

```bash
git clone https://github.com/h1mnish/python-cloud-sentinel-security-detection-engine.git
cd python-cloud-sentinel-security-detection-engine
```

### 2. Create a virtual environment

Windows PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Usage

Run the detection engine using a sample event.

### Analyze unusual API activity

```bash
python main.py --file samples/unusual_api_activity.json
```

### Analyze suspicious login activity

```bash
python main.py --file samples/suspicious_login.json
```

### Analyze security group changes

```bash
python main.py --file samples/security_group_change.json
```

### Analyze normal activity

```bash
python main.py --file samples/normal_event.json
```

Normal events do not generate security alerts.

### Custom configuration paths

```bash
python main.py --file samples/suspicious_login.json --settings config/settings.yaml --rules config/rules.yaml
```

Generated alerts are saved in the configured alerts directory. Processing logs are written to `logs/cloud-sentinel.log` by default.

## Example Detection Output

Illustrative example:

```text
[INFO] Detection rule matched: API-001 - Unusual API activity
[INFO] Risk score calculated: 45/100
[ALERT] Severity classified: MEDIUM
[INFO] Security alert generated.
```

Generated alerts contain structured information such as:

- Alert UUID
- Event ID and event name
- UTC detection timestamp
- Severity and risk score
- Detection explanation and reasons
- Matched rule details
- Source IP address
- User identity
- Affected resource

## Testing

Run the automated test suite:

```bash
python -m pytest -v
```

### Test Coverage

The test suite covers:

- Event validation and invalid input handling
- Detection rule matching
- Suspicious login and unusual API activity detection
- Security group and IAM activity detection
- Normal-event alert suppression
- Risk score boundaries and severity classification
- Structured alert generation and JSON persistence

**Latest recorded test result: 14 passed.**

## Screenshots and Demonstration

The following screenshots document the project's detection workflow, configuration, alert handling, and test execution.

### 01 — Lambda Function Overview and Monitoring

<img width="1678" height="882" alt="screenshots01-lambda-overview" src="https://github.com/user-attachments/assets/6342ce55-01d1-4117-8a3f-cc5e5816d08c" />


### 02 — EventBridge Rules and Targets

<img width="1671" height="885" alt="screenshots02-eventbridge-rules" src="https://github.com/user-attachments/assets/a5b6f41a-bbc1-4077-89cf-1693dc5bfc3c" />


### 03 — CloudWatch Logs Insights

<img width="1661" height="781" alt="screenshots03-cloudwatch-logs" src="https://github.com/user-attachments/assets/30b3956a-1823-46cb-b020-f1632aea1160" />


### 04 — SNS Security Alerts

<img width="1672" height="585" alt="screenshots04-sns-security-alerts" src="https://github.com/user-attachments/assets/977ef5ac-190e-42e7-9351-71eb4e72656f" />


### 05 — CloudTrail Event History

<img width="1663" height="776" alt="screenshots05-cloudtrail-history" src="https://github.com/user-attachments/assets/eeb7e8e1-bf17-4090-babc-8916ea0b89ea" />


### 06 — IAM Role and Permissions

<img width="1665" height="799" alt="screenshots06-iam-permissions" src="https://github.com/user-attachments/assets/4797172e-6283-4a91-95da-849a8d9132f3" />


### 07 — Security Hub Findings

<img width="1664" height="739" alt="screenshots07-security-hub-findings" src="https://github.com/user-attachments/assets/420b4ea0-1421-49ce-90ac-37da26c54b5b" />


### 08 — Python Detection Output

<img width="1774" height="860" alt="screenshots08-python-detection-output" src="https://github.com/user-attachments/assets/74d09b4f-c334-4fd8-b2a4-d24396412100" />


### 09 — Automated Testing Results

<img width="1777" height="888" alt="screenshots09-testing-results" src="https://github.com/user-attachments/assets/ed0e0b0b-b5d3-4da6-b875-cc665c30026f" />


## Current Limitations

- Accepts normalized local JSON events rather than collecting live cloud telemetry.
- Does not include AWS SDKs, cloud APIs, event streams, or provider integrations.
- Does not persist cross-event correlation state.
- Repeated failed-login detection uses the `failed_login_count` field supplied in the event.
- Unusual API activity and login novelty rely on explicit event indicators such as `unusual_api_activity`, `new_device`, and `new_location`.
- Does not learn behavioral baselines or independently determine whether an event is anomalous.
- Evaluates rules on individual events using the documented operators.

## Future Improvements

Potential future extensions include:

- AWS and other cloud-provider event adapters.
- Live event ingestion and monitoring.
- Persistent identity and behavioral baselines.
- Cross-event correlation and aggregation.
- Alert delivery integrations.
- Rule versioning and management.
- Expanded event schemas and validation.

These are proposed enhancements and are not part of the current implementation.

## Author

**Himnish Tyagi**

GitHub: [@h1mnish](https://github.com/h1mnish)

---

*Python Cloud Sentinel — Security Event Detection Through Configurable Rules and Risk Analysis.*
