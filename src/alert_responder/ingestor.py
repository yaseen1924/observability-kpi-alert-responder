"""Parsers for JSONL security/application logs, KPI metrics, and response rules."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml


@dataclass
class LogEvent:
    """Normalized application or security log entry."""

    timestamp: datetime
    service: str
    source_ip: str
    event_type: str
    status_code: int
    user: str
    message: str


@dataclass
class MetricRecord:
    """Normalized KPI telemetry record for a service."""

    service: str
    latency_p95_ms: float
    error_5xx_rate_pct: float
    memory_utilization_pct: float
    pod_restarts: int


def load_logs_jsonl(path: Path) -> list[LogEvent]:
    """Load and normalize JSONL log records."""
    if not path.is_file():
        raise FileNotFoundError(f"Logs file not found: {path}")

    events: list[LogEvent] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        raw = json.loads(stripped)
        if not isinstance(raw, dict) or "timestamp" not in raw:
            raise ValueError(f"Invalid log record on line {idx}: missing 'timestamp'.")
        ts = datetime.fromisoformat(str(raw["timestamp"]).replace("Z", "+00:00"))
        events.append(
            LogEvent(
                timestamp=ts,
                service=str(raw.get("service", "unknown")),
                source_ip=str(raw.get("source_ip", "0.0.0.0")),
                event_type=str(raw.get("event_type", "app")),
                status_code=int(raw.get("status_code", 200)),
                user=str(raw.get("user", "anonymous")),
                message=str(raw.get("message", "")),
            )
        )
    return events


def load_metrics_json(path: Path) -> list[MetricRecord]:
    """Load service KPI metrics from JSON."""
    if not path.is_file():
        raise FileNotFoundError(f"Metrics file not found: {path}")

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Metrics JSON must be a list of service metric records.")

    records: list[MetricRecord] = []
    for item in data:
        records.append(
            MetricRecord(
                service=str(item["service"]),
                latency_p95_ms=float(item.get("latency_p95_ms", 0.0)),
                error_5xx_rate_pct=float(item.get("error_5xx_rate_pct", 0.0)),
                memory_utilization_pct=float(item.get("memory_utilization_pct", 0.0)),
                pod_restarts=int(item.get("pod_restarts", 0)),
            )
        )
    return records


def load_response_rules(path: Path) -> dict:
    """Load YAML SLO thresholds and routing rules."""
    if not path.is_file():
        raise FileNotFoundError(f"Response rules file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "slo_thresholds" not in data:
        raise ValueError("Response rules YAML must define 'slo_thresholds'.")
    return data
