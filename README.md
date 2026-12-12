# Observability KPI & Alert Responder

[![CI Validation](https://github.com/yaseen1924/observability-kpi-alert-responder/actions/workflows/ci.yml/badge.svg)](https://github.com/yaseen1924/observability-kpi-alert-responder/actions/workflows/ci.yml)
[![CloudWatch](https://img.shields.io/badge/AWS-CloudWatch-FF9900?logo=amazonaws&logoColor=white)](https://aws.amazon.com/cloudwatch/)
[![Datadog](https://img.shields.io/badge/Datadog-Monitors-632CA6?logo=datadog&logoColor=white)](https://www.datadoghq.com/)
[![Splunk](https://img.shields.io/badge/Splunk-SPL_Alerts-000000?logo=splunk&logoColor=white)](https://www.splunk.com/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## 1. Professional Project Overview

**Observability KPI & Alert Responder** pairs declarative monitoring-as-code alert definitions across **AWS CloudWatch**, **Datadog**, and **Splunk** with a Python telemetry correlation & automated response engine (`alert-responder`) that detects SLO/KPI breaches and brute-force security bursts, deduplicates alert storms, and generates structured **ServiceNow** and **JIRA** incident payloads with linked remediation runbooks.

## 2. Project Objectives

- Centralize alert definitions for CloudWatch, Datadog, and Splunk as version-controlled observability-as-code artifacts.
- Automate detection of p95 latency breaches, HTTP 5xx error spikes, container memory saturation, pod CrashLoopBackOff restarts, and sliding-window authentication brute-force bursts.
- Reduce operational alert fatigue through alert correlation and automated ServiceNow/JIRA incident routing.

## 3. Key Features

- **Multi-Platform Monitoring-as-Code Configs**:
  - `configs/cloudwatch/alarms.json` & `dashboard.json`: Metric alarms for ELB 5xx count, target response p95, and CloudTrail unauthorized API calls.
  - `configs/datadog/monitors.json`: Monitors for Kubernetes container restarts, `auth-gateway` 401 bursts, and working-set memory saturation.
  - `configs/splunk/security_alerts.spl`: Saved SPL queries for brute-force auth, 5xx bursts, OOM/CrashLoopBackOff events, and unapproved `sudo` invocations.
- **Sliding-Window Log & KPI Detector**: Evaluates JSONL logs and JSON metric snapshots against SLO policies in `configs/response_rules.yaml`.
- **Alert Correlator & ITSM Router**: Groups related alerts by `(service, source_entity)` and generates ServiceNow (`cmdb_ci`, impact, urgency, `assignment_group`, `u_remediation_runbook`) and JIRA (`project`, `priority`, `labels`) dry-run payloads.

## 4. Technologies and Tools Used

| Category | Technology / Tool | Role in Project |
|---|---|---|
| Cloud & APM Monitoring | AWS CloudWatch, Datadog | Declarative metric alarms, dashboards, and Kubernetes/log monitors |
| SIEM & Log Analytics | Splunk SPL | Security correlation queries for auth bursts and privilege escalation |
| Anomaly & ITSM Engine | Python 3.11+, PyYAML (`alert-responder`) | Telemetry ingestion, sliding-window detection, correlation, ticket formatting |
| ITSM Integration Schemas | ServiceNow Incident & JIRA Issue Payloads | Standardized P1–P3 routing with remediation runbook mapping |
| Testing & CI | pytest, Ruff, GitHub Actions | Config schema validation, anomaly detection tests, and CLI checks |

## 5. System Architecture / Workflow

1. **Validate Monitoring Definitions**: `alert_responder.config_validator` checks CloudWatch alarm/dashboard schemas, Datadog monitor definitions, Splunk SPL queries, and `response_rules.yaml`.
2. **Ingest & Detect**: `ingestor` and `detector` evaluate metrics and JSONL security logs using sliding time windows (`auth_failures_window_seconds`).
3. **Correlate & Route**: `correlator` consolidates multi-signal spikes (e.g., latency + 5xx metrics + 5xx logs) into single actionable incidents mapped to ServiceNow/JIRA assignment groups and runbooks.

## 6. Project Architecture Diagram

```mermaid
flowchart LR
    CW["CloudWatch / Datadog / Splunk Configs"] --> VAL["validate-configs"]
    LOGS["JSONL Security Logs"] --> DET["detector.py (Sliding Window & SLO)"]
    MET["JSON Service KPIs"] --> DET
    DET --> CORR["correlator.py (Deduplication)"]
    CORR --> ROUTER["router.py (ServiceNow & JIRA Payloads)"]
```

## 7. Repository Structure

```text
observability-kpi-alert-responder/
├── .github/
│   └── workflows/
│       └── ci.yml
├── configs/
│   ├── cloudwatch/
│   │   ├── alarms.json
│   │   └── dashboard.json
│   ├── datadog/
│   │   └── monitors.json
│   ├── response_rules.yaml
│   └── splunk/
│       └── security_alerts.spl
├── examples/
│   ├── sample_logs.jsonl
│   └── sample_metrics.json
├── src/
│   └── alert_responder/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── config_validator.py
│       ├── correlator.py
│       ├── detector.py
│       ├── ingestor.py
│       └── router.py
├── tests/
│   └── test_alert_responder.py
├── .gitignore
├── LICENSE
├── pyproject.toml
└── requirements.txt
```

## 8. Prerequisites

- Python 3.10+ (verified locally on Python 3.13.0 and in CI on Python 3.11)
- Git
- AWS / Datadog / Splunk / ServiceNow API credentials only if integrating dry-run payloads with live external endpoints

## 9. Installation and Setup

```bash
git clone https://github.com/yaseen1924/observability-kpi-alert-responder.git
cd observability-kpi-alert-responder
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## 10. Configuration

Adjust SLO thresholds (`latency_p95_ms_max`, `error_5xx_rate_pct_max`, `auth_failures_threshold`, `auth_failures_window_seconds`) and severity routing groups (`P1`, `P2`, `P3`) in `configs/response_rules.yaml`.

## 11. Step-by-Step Execution Instructions

1. **Validate all CloudWatch, Datadog, Splunk, and YAML configs**:
   ```bash
   python -m alert_responder validate-configs configs
   ```
2. **Analyze sample logs and KPI metrics** to generate correlated Markdown incident summaries:
   ```bash
   python -m alert_responder analyze --logs examples/sample_logs.jsonl --metrics examples/sample_metrics.json
   ```
3. **Export full ServiceNow and JIRA JSON payloads**:
   ```bash
   python -m alert_responder analyze --logs examples/sample_logs.jsonl --metrics examples/sample_metrics.json --format json --output incidents.json
   ```

## 12. Usage Examples

```bash
python -m alert_responder analyze --logs examples/sample_logs.jsonl --metrics examples/sample_metrics.json --rules configs/response_rules.yaml
```

## 13. Testing and Validation

### Local Verification (Executed)

```bash
ruff check src tests
python -m pytest -v
```

Observed results:
- `ruff check src tests`: `All checks passed!`
- `pytest -v`: `3 passed` covering config schema validation (`5` config files, `3` CloudWatch alarms, `3` Datadog monitors, `4` Splunk SPL queries), sliding-window brute-force + SLO anomaly detection (`6` raw alerts grouped into `3` correlated incidents), ServiceNow/JIRA payload generation, and CLI exit codes.

### GitHub Actions CI & Environment Scope

- `.github/workflows/ci.yml` executes `ruff check`, `pytest -v`, `validate-configs`, and sample log/metric analysis on `ubuntu-latest`.
- ServiceNow/JIRA routing generates dry-run JSON payloads locally without requiring live SaaS credentials or modifying external ITSM instances.

## 14. Security Considerations

- **Offline Dry-Run Routing**: No live ServiceNow, JIRA, AWS, Datadog, or Splunk credentials are stored or transmitted.
- **Brute-Force Detection**: Sliding-window aggregation catches bursts (`>= 5` failures in `300s`) regardless of log arrival spacing and prioritizes `P1` escalation to `SecOps-Incident-Response`.
- **Least-Privilege CI**: GitHub Actions runs under `permissions: contents: read`.

## 15. Expected Results

Verified output from `python -m alert_responder validate-configs configs`:

```text
Validated 5 config files (3 CloudWatch alarms, 3 Datadog monitors, 4 Splunk queries).
```

Verified output from `python -m alert_responder analyze --logs examples/sample_logs.jsonl --metrics examples/sample_metrics.json`:

```markdown
# Observability KPI & Security Alert Response Report

- **Raw Anomalies Detected:** 6
- **Correlated Incidents:** 3
- **ITSM Tickets Prepared (Dry-Run):** 3

| Severity | Service | Source Entity | Alerts Grouped | Runbook | Assignment Group |
|---|---|---|---|---|---|
| P1 | `auth-gateway` | `auth-gateway:198.51.100.44` | 1 | `RB-SEC-001-BruteForce-Containment` | `SecOps-Incident-Response` |
| P2 | `billing-worker` | `billing-worker:billing-worker` | 2 | `RB-SRE-004-Service-Degradation` | `Cloud-Platform-SRE` |
| P2 | `orders-api` | `orders-api:orders-api` | 3 | `RB-SRE-004-Service-Degradation` | `Cloud-Platform-SRE` |
```

## 16. Workflow & Output Examples

Notice how `orders-api` had 3 separate anomalies (`LATENCY_P95_BREACH`, `HTTP_5XX_SPIKE`, `HTTP_5XX_LOG_BURST`), which `correlator.py` consolidated into 1 correlated ServiceNow incident assigned to `Cloud-Platform-SRE` with runbook `RB-SRE-004-Service-Degradation`.

## 17. Troubleshooting

- **`Error: Logs file not found` / `Metrics file not found`**: Confirm relative paths match `examples/sample_logs.jsonl` and `examples/sample_metrics.json`.
- **`Response rules YAML must define 'slo_thresholds'`**: Verify `configs/response_rules.yaml` includes top-level `slo_thresholds` and `routing` keys.

## 18. Future Improvements

- Add optional webhook dispatchers for ServiceNow Table API and Slack/Teams guarded by explicit environment tokens.
- Support Prometheus Alertmanager rule YAML ingestion alongside CloudWatch and Datadog schemas.

## 19. License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for full details.
