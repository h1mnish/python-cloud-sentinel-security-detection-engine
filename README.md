# Python Cloud Sentinel — AWS Security Detection Engine

A Python-based cloud security detection and alerting system deployed on **Amazon Web Services (AWS)**. The project uses AWS Lambda, Amazon EventBridge, Amazon CloudWatch, Amazon SNS, AWS IAM and AWS security services to process security events, identify suspicious activity, calculate risk severity and support security monitoring.

## Architecture Overview

The system uses an event-driven serverless architecture.

1. **Amazon EventBridge** monitors configured security events and routes matching GuardDuty findings to the detection Lambda function.
2. **AWS Lambda** runs the Python-based security detection engine.
3. **Python Detection Engine** validates incoming events, evaluates detection rules and calculates risk scores.
4. **Amazon CloudWatch** collects execution logs and provides monitoring and log analysis.
5. **Amazon SNS** provides the configured security-alert notification channel.
6. **AWS IAM** controls Lambda execution permissions and access to required AWS resources.
7. **AWS Security Hub** provides centralized visibility into security findings and their severity.

## AWS Services Used

| AWS Service | Purpose |
|---|---|
| AWS Lambda | Serverless execution of the Python detection engine |
| Amazon EventBridge | Event-driven security event routing |
| Amazon CloudWatch | Execution logs, monitoring and log analysis |
| Amazon SNS | Security alert notification channel |
| AWS CloudTrail | AWS account activity and API event auditing |
| AWS IAM | Execution roles and least-privilege permissions |
| AWS Security Hub | Centralized security findings and severity visibility |
| Amazon GuardDuty | Security finding event source |

**Deployment Region:** Asia Pacific (Mumbai) — `ap-south-1`

## Key Features

- Python-based security event processing.
- Configurable detection rules using YAML.
- Event validation and structured event analysis.
- Detection of unusual API activity.
- Suspicious login and repeated failed-login detection.
- Risky security-group configuration detection.
- Unauthorized IAM activity detection.
- Risk scoring from 0–100.
- LOW, MEDIUM and HIGH severity classification.
- Structured JSON security alerts.
- Event-driven serverless execution.
- CloudWatch logging and monitoring.
- IAM-based access control.
- Automated testing with pytest.

## Detection and Risk Scoring

The detection engine evaluates security events against configured rules.

| Risk Score | Severity |
|---|---|
| 0–39 | LOW |
| 40–69 | MEDIUM |
| 70–100 | HIGH |

Each generated alert includes relevant event information, matched detection rules, risk score, severity and detection explanation.

## Project Structure

```text
python-cloud-sentinel-security-detection-engine/
│
├── config/
│   ├── rules.yaml
│   └── settings.yaml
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
├── samples/
│   ├── normal_event.json
│   ├── suspicious_login.json
│   ├── unusual_api_activity.json
│   └── security_group_change.json
│
├── tests/
│   ├── __init__.py
│   ├── test_alerts.py
│   ├── test_detection.py
│   ├── test_risk_scoring.py
│   ├── test_rules.py
│   └── test_validation.py
│
├── docs/
│   └── images/
│
├── alerts/
├── logs/
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

## AWS Deployment Screenshots

### 1. AWS Lambda — Detection Engine

The Python security detection function deployed on AWS Lambda, with its execution status and monitoring metrics.

<img width="1678" height="882" alt="screenshots01-lambda-overview" src="https://github.com/user-attachments/assets/360738fb-5915-4653-aec4-147156a40ab0" />


### 2. Amazon EventBridge — Event Routing

Configured security event rule with GuardDuty Finding event pattern and Lambda target.

<img width="1671" height="885" alt="screenshots02-eventbridge-rules" src="https://github.com/user-attachments/assets/f6109608-dc90-4500-bc7e-ad5717a4b10d" />


### 3. Amazon CloudWatch — Logs Insights

CloudWatch log group and Logs Insights query used to inspect security event processing records.

<img width="1661" height="781" alt="screenshots03-cloudwatch-logs" src="https://github.com/user-attachments/assets/46055ff6-1ae7-4460-bc87-135658f0d94d" />


### 4. Amazon SNS — Security Alerts

SNS security alert topic and subscription configuration.

<img width="1672" height="585" alt="screenshots04-sns-security-alerts" src="https://github.com/user-attachments/assets/918bfbda-0208-403f-8983-f507265f00a8" />


### 5. AWS CloudTrail — Event History

CloudTrail event history showing AWS management activity associated with the EventBridge configuration.

<img width="1663" height="776" alt="screenshots05-cloudtrail-history" src="https://github.com/user-attachments/assets/115a01f5-ba26-4273-8571-008f037cef93" />


### 6. AWS IAM — Permissions

Lambda execution role with CloudWatch logging permissions and a dedicated SNS publishing policy.

<img width="1665" height="799" alt="screenshots06-iam-permissions" src="https://github.com/user-attachments/assets/e4b4bcfa-dad4-4f85-a52a-aea30aac185b" />


### 7. AWS Security Hub — Findings

Security findings displayed with severity classifications and resource information.

<img width="1664" height="739" alt="screenshots07-security-hub-findings" src="https://github.com/user-attachments/assets/9eb34d05-8c15-4907-957f-45e51a2eca24" />


## Python Implementation

The Python application provides the detection logic, event validation, rule evaluation, risk scoring and structured alert generation.

<img width="1774" height="860" alt="screenshots08-python-detection-output" src="https://github.com/user-attachments/assets/5e76466e-9e90-49dd-9850-50528e3936c2" />


## Testing

The project includes automated tests for:

- Event validation.
- Detection rule matching.
- Suspicious activity detection.
- Security group change detection.
- Risk score boundaries.
- Alert generation and JSON persistence.

**Test Results: 14 passed**

<img width="1777" height="888" alt="screenshots09-testing-results" src="https://github.com/user-attachments/assets/30b76b9f-e073-4f05-99d8-40c2e25cf741" />


Run the test suite locally:

```bash
python -m pytest -v
```

## Local Setup

```bash
git clone https://github.com/h1mnish/python-cloud-sentinel-security-detection-engine.git

cd python-cloud-sentinel-security-detection-engine

python -m venv .venv
```

Activate the virtual environment on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run a sample event:

```bash
python main.py --file samples/security_group_change.json
```

Run all tests:

```bash
python -m pytest -v
```

## Future Improvements

- Expanded event-source coverage.
- Persistent cross-event correlation.
- Behavioral baselines for anomaly detection.
- Additional detection rules.
- Enhanced alert enrichment and notification workflows.
- Infrastructure as Code deployment.
- Expanded automated integration testing.

## Author

**Himnish Tyagi**

GitHub: [@h1mnish](https://github.com/h1mnish)

---

**Python Cloud Sentinel — AWS-based Security Detection and Monitoring**
