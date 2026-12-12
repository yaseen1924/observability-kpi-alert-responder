"""KPI SLO breach and sliding-window security log anomaly detectors."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from alert_responder.ingestor import LogEvent, MetricRecord


@dataclass
class RawAlert:
    """Single detected KPI or security log anomaly prior to correlation."""

    alert_type: str
    severity: str
    service: str
    source_entity: str
    summary: str
    observed_value: str
    threshold_value: str


def detect_metric_anomalies(metrics: list[MetricRecord], thresholds: dict) -> list[RawAlert]:
    """Evaluate service KPI telemetry against SLO limits."""
    alerts: list[RawAlert] = []
    max_lat = float(thresholds.get("latency_p95_ms_max", 800))
    max_5xx = float(thresholds.get("error_5xx_rate_pct_max", 2.0))
    max_mem = float(thresholds.get("memory_utilization_pct_max", 90.0))
    max_rst = int(thresholds.get("pod_restarts_max", 3))

    for m in metrics:
        if m.latency_p95_ms > max_lat:
            alerts.append(
                RawAlert(
                    alert_type="LATENCY_P95_BREACH",
                    severity="P2",
                    service=m.service,
                    source_entity=m.service,
                    summary=f"Latency p95 ({m.latency_p95_ms:.1f}ms) breached SLO.",
                    observed_value=f"{m.latency_p95_ms:.1f}ms",
                    threshold_value=f"<= {max_lat:.1f}ms",
                )
            )
        if m.error_5xx_rate_pct > max_5xx:
            alerts.append(
                RawAlert(
                    alert_type="HTTP_5XX_SPIKE",
                    severity="P2",
                    service=m.service,
                    source_entity=m.service,
                    summary=f"HTTP 5xx error rate ({m.error_5xx_rate_pct:.2f}%) exceeded SLO.",
                    observed_value=f"{m.error_5xx_rate_pct:.2f}%",
                    threshold_value=f"<= {max_5xx:.2f}%",
                )
            )
        if m.memory_utilization_pct > max_mem:
            alerts.append(
                RawAlert(
                    alert_type="MEMORY_SATURATION",
                    severity="P3",
                    service=m.service,
                    source_entity=m.service,
                    summary=f"Memory saturation at {m.memory_utilization_pct:.1f}%.",
                    observed_value=f"{m.memory_utilization_pct:.1f}%",
                    threshold_value=f"<= {max_mem:.1f}%",
                )
            )
        if m.pod_restarts >= max_rst:
            alerts.append(
                RawAlert(
                    alert_type="POD_CRASHLOOP",
                    severity="P2",
                    service=m.service,
                    source_entity=m.service,
                    summary=f"Pod restarted {m.pod_restarts} times in observation window.",
                    observed_value=str(m.pod_restarts),
                    threshold_value=f"< {max_rst}",
                )
            )
    return alerts


def detect_log_anomalies(events: list[LogEvent], thresholds: dict) -> list[RawAlert]:
    """Detect sliding-window brute-force auth bursts and repeated 5xx log errors."""
    alerts: list[RawAlert] = []
    window_sec = int(thresholds.get("auth_failures_window_seconds", 300))
    auth_limit = int(thresholds.get("auth_failures_threshold", 5))
    window = timedelta(seconds=window_sec)

    auth_by_ip: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    http_5xx_by_service: dict[str, list[LogEvent]] = defaultdict(list)

    for ev in sorted(events, key=lambda e: e.timestamp):
        if ev.event_type == "auth_failure" or ev.status_code == 401:
            auth_by_ip[(ev.service, ev.source_ip)].append(ev)
        if ev.status_code >= 500:
            http_5xx_by_service[ev.service].append(ev)

    for (service, src_ip), evs in auth_by_ip.items():
        left = 0
        max_in_win = 0
        for right in range(len(evs)):
            while evs[right].timestamp - evs[left].timestamp > window:
                left += 1
            max_in_win = max(max_in_win, right - left + 1)
        if max_in_win >= auth_limit:
            alerts.append(
                RawAlert(
                    alert_type="AUTH_BRUTE_FORCE_BURST",
                    severity="P1",
                    service=service,
                    source_entity=src_ip,
                    summary=(
                        f"{max_in_win} auth failures from {src_ip} within {window_sec}s "
                        f"against {service}."
                    ),
                    observed_value=f"{max_in_win} failures/{window_sec}s",
                    threshold_value=f"< {auth_limit} failures/{window_sec}s",
                )
            )

    for service, evs in http_5xx_by_service.items():
        if len(evs) >= 3:
            alerts.append(
                RawAlert(
                    alert_type="HTTP_5XX_LOG_BURST",
                    severity="P2",
                    service=service,
                    source_entity=service,
                    summary=f"{len(evs)} HTTP 5xx log events observed on {service}.",
                    observed_value=f"{len(evs)} errors",
                    threshold_value="< 3 errors",
                )
            )

    return alerts
