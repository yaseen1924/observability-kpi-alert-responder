"""CLI for observability-kpi-alert-responder."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from alert_responder.config_validator import validate_configs_dir
from alert_responder.correlator import correlate_alerts
from alert_responder.detector import detect_log_anomalies, detect_metric_anomalies
from alert_responder.ingestor import load_logs_jsonl, load_metrics_json, load_response_rules
from alert_responder.router import route_incidents


def _format_markdown(raw_count: int, incidents: list, payloads: list[dict]) -> str:
    lines = [
        "# Observability KPI & Security Alert Response Report",
        "",
        f"- **Raw Anomalies Detected:** {raw_count}",
        f"- **Correlated Incidents:** {len(incidents)}",
        f"- **ITSM Tickets Prepared (Dry-Run):** {len(payloads)}",
        "",
    ]
    if not payloads:
        lines.append("All KPI telemetry and security logs are within SLO thresholds.")
        return "\n".join(lines)

    lines.extend([
        "| Severity | Service | Source Entity | Alerts Grouped | Runbook | Assignment Group |",
        "|---|---|---|---|---|---|",
    ])
    for item in payloads:
        sn = item["servicenow_payload"]
        lines.append(
            f"| {item['severity']} | `{sn['cmdb_ci']}` | `{item['fingerprint']}` | "
            f"{item['correlated_alerts']} | `{item['runbook_id']}` | `{sn['assignment_group']}` |"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser."""
    parser = argparse.ArgumentParser(
        prog="alert-responder",
        description="Analyze observability logs & KPIs and validate monitoring-as-code configs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-configs", help="Validate CloudWatch, Datadog, Splunk, YAML.")
    p_val.add_argument("configs_dir", default="configs", nargs="?")

    p_ana = sub.add_parser("analyze", help="Detect anomalies & emit ITSM incident payloads.")
    p_ana.add_argument("--logs", required=True, help="JSONL logs path.")
    p_ana.add_argument("--metrics", required=True, help="JSON metrics path.")
    p_ana.add_argument("--rules", default="configs/response_rules.yaml")
    p_ana.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_ana.add_argument("--output", help="Optional output file path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate-configs":
        cfg_dir = Path(args.configs_dir)
        if not cfg_dir.is_dir():
            print(f"Error: directory not found: {cfg_dir}", file=sys.stderr)
            return 2
        res = validate_configs_dir(cfg_dir)
        if not res.passed:
            for err in res.errors:
                print(f"FAIL: {err}", file=sys.stderr)
            return 1
        print(
            f"Validated {res.files_checked} config files "
            f"({res.alarms_count} CloudWatch alarms, {res.monitors_count} Datadog monitors, "
            f"{res.spl_queries_count} Splunk queries)."
        )
        return 0

    logs = load_logs_jsonl(Path(args.logs))
    metrics = load_metrics_json(Path(args.metrics))
    rules = load_response_rules(Path(args.rules))
    thresholds = rules["slo_thresholds"]

    raw_alerts = detect_metric_anomalies(metrics, thresholds) + detect_log_anomalies(
        logs, thresholds
    )
    incidents = correlate_alerts(raw_alerts)
    payloads = route_incidents(incidents, rules)

    if args.format == "json":
        output = json.dumps(
            {
                "raw_alerts_count": len(raw_alerts),
                "correlated_incidents_count": len(incidents),
                "routed_tickets": payloads,
            },
            indent=2,
        )
    else:
        output = _format_markdown(len(raw_alerts), incidents, payloads)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
        print(f"Wrote incident response report to {args.output}")
    else:
        print(output)
    return 0
