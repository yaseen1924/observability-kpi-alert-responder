"""ServiceNow & JIRA dry-run incident payload generator."""

from __future__ import annotations

from alert_responder.correlator import CorrelatedIncident


def route_incidents(incidents: list[CorrelatedIncident], rules: dict) -> list[dict]:
    """Translate correlated incidents into ServiceNow & JIRA dry-run payloads."""
    routing_table = rules.get("routing") or {}
    default_route = {
        "servicenow_impact": "2 - Medium",
        "servicenow_urgency": "2 - Medium",
        "assignment_group": "Cloud-Platform-SRE",
        "jira_priority": "Medium",
        "runbook": "RB-GEN-001-Triage",
    }

    routed: list[dict] = []
    for inc in incidents:
        policy = routing_table.get(inc.severity, default_route)
        short_desc = f"[{inc.severity}] {inc.service} ({inc.source_entity}): " + ", ".join(
            inc.alert_types
        )
        routed.append(
            {
                "fingerprint": inc.fingerprint,
                "severity": inc.severity,
                "correlated_alerts": inc.event_count,
                "runbook_id": policy["runbook"],
                "servicenow_payload": {
                    "short_description": short_desc,
                    "description": inc.summary,
                    "impact": policy["servicenow_impact"],
                    "urgency": policy["servicenow_urgency"],
                    "assignment_group": policy["assignment_group"],
                    "cmdb_ci": inc.service,
                    "u_remediation_runbook": policy["runbook"],
                },
                "jira_payload": {
                    "project": "SECOPS" if inc.severity == "P1" else "SRE",
                    "issuetype": "Incident",
                    "priority": policy["jira_priority"],
                    "summary": short_desc,
                    "description": f"{inc.summary}\nRunbook: {policy['runbook']}",
                    "labels": ["observability-auto", inc.severity.lower(), inc.service],
                },
            }
        )
    return routed
