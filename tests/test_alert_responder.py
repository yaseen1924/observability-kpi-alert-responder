"""Tests for KPI/log anomaly detection, correlation, ITSM routing, and config validation."""

import json
from pathlib import Path

from alert_responder.cli import main
from alert_responder.config_validator import validate_configs_dir
from alert_responder.correlator import correlate_alerts
from alert_responder.detector import detect_log_anomalies, detect_metric_anomalies
from alert_responder.ingestor import load_logs_jsonl, load_metrics_json, load_response_rules
from alert_responder.router import route_incidents

ROOT = Path(__file__).resolve().parent.parent


def test_observability_configs_validate_cleanly() -> None:
    res = validate_configs_dir(ROOT / "configs")
    assert res.passed is True
    assert res.files_checked == 5
    assert res.alarms_count == 3
    assert res.monitors_count == 3
    assert res.spl_queries_count == 4


def test_end_to_end_anomaly_detection_correlation_and_routing() -> None:
    rules = load_response_rules(ROOT / "configs" / "response_rules.yaml")
    logs = load_logs_jsonl(ROOT / "examples" / "sample_logs.jsonl")
    metrics = load_metrics_json(ROOT / "examples" / "sample_metrics.json")

    raw_alerts = detect_metric_anomalies(metrics, rules["slo_thresholds"]) + detect_log_anomalies(
        logs, rules["slo_thresholds"]
    )
    assert len(raw_alerts) == 6

    incidents = correlate_alerts(raw_alerts)
    assert len(incidents) == 3
    assert incidents[0].severity == "P1"
    assert incidents[0].source_entity == "198.51.100.44"

    tickets = route_incidents(incidents, rules)
    by_fp = {t["fingerprint"]: t for t in tickets}
    assert tickets[0]["servicenow_payload"]["assignment_group"] == "SecOps-Incident-Response"
    assert tickets[0]["jira_payload"]["project"] == "SECOPS"
    assert by_fp["billing-worker:billing-worker"]["correlated_alerts"] == 2
    assert by_fp["orders-api:orders-api"]["correlated_alerts"] == 3


def test_cli_validate_and_analyze_json(tmp_path: Path) -> None:
    out_json = tmp_path / "incidents.json"
    assert main(["validate-configs", str(ROOT / "configs")]) == 0
    assert (
        main(
            [
                "analyze",
                "--logs",
                str(ROOT / "examples" / "sample_logs.jsonl"),
                "--metrics",
                str(ROOT / "examples" / "sample_metrics.json"),
                "--rules",
                str(ROOT / "configs" / "response_rules.yaml"),
                "--format",
                "json",
                "--output",
                str(out_json),
            ]
        )
        == 0
    )
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["raw_alerts_count"] == 6
    assert data["correlated_incidents_count"] == 3
