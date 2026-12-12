"""Alert deduplication and correlation engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from alert_responder.detector import RawAlert

_PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


@dataclass
class CorrelatedIncident:
    """Deduplicated operational incident grouping one or more raw alerts."""

    fingerprint: str
    severity: str
    service: str
    source_entity: str
    alert_types: list[str]
    event_count: int
    summary: str

    def to_dict(self) -> dict:
        return asdict(self)


def correlate_alerts(alerts: list[RawAlert]) -> list[CorrelatedIncident]:
    """Group related alerts by `(service, source_entity)` to suppress alert storms."""
    grouped: dict[tuple[str, str], list[RawAlert]] = {}
    for alert in alerts:
        key = (alert.service, alert.source_entity)
        grouped.setdefault(key, []).append(alert)

    incidents: list[CorrelatedIncident] = []
    for (service, entity), items in grouped.items():
        best_sev = min(
            (i.severity for i in items),
            key=lambda s: _PRIORITY_RANK.get(s, 9),
        )
        alert_types = sorted({i.alert_type for i in items})
        combined_summary = "; ".join(dict.fromkeys(i.summary for i in items))
        incidents.append(
            CorrelatedIncident(
                fingerprint=f"{service}:{entity}",
                severity=best_sev,
                service=service,
                source_entity=entity,
                alert_types=alert_types,
                event_count=len(items),
                summary=combined_summary,
            )
        )

    incidents.sort(key=lambda inc: (_PRIORITY_RANK.get(inc.severity, 9), inc.fingerprint))
    return incidents
