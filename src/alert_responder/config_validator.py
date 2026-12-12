"""Validation for CloudWatch, Datadog, Splunk, and YAML routing configurations."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class ConfigValidationResult:
    """Summary of observability config validation."""

    files_checked: int
    alarms_count: int
    monitors_count: int
    spl_queries_count: int
    errors: list[str]

    @property
    def passed(self) -> bool:
        return len(self.errors) == 0


def validate_configs_dir(configs_dir: Path) -> ConfigValidationResult:
    """Validate CloudWatch, Datadog, Splunk SPL, and response_rules.yaml files."""
    if not configs_dir.is_dir():
        raise FileNotFoundError(f"Configs directory not found: {configs_dir}")

    errors: list[str] = []
    files_checked = 0
    alarms_count = 0
    monitors_count = 0
    spl_count = 0

    cw_alarms = configs_dir / "cloudwatch" / "alarms.json"
    if cw_alarms.is_file():
        files_checked += 1
        data = json.loads(cw_alarms.read_text(encoding="utf-8"))
        alarms = data.get("alarms") or []
        alarms_count = len(alarms)
        for alarm in alarms:
            for req in ("AlarmName", "Namespace", "MetricName", "Threshold", "ComparisonOperator"):
                if req not in alarm:
                    errors.append(f"{cw_alarms}: alarm missing '{req}'")

    cw_dash = configs_dir / "cloudwatch" / "dashboard.json"
    if cw_dash.is_file():
        files_checked += 1
        dash = json.loads(cw_dash.read_text(encoding="utf-8"))
        if not isinstance(dash.get("widgets"), list) or not dash["widgets"]:
            errors.append(f"{cw_dash}: dashboard must define non-empty 'widgets'")

    dd_mon = configs_dir / "datadog" / "monitors.json"
    if dd_mon.is_file():
        files_checked += 1
        dd = json.loads(dd_mon.read_text(encoding="utf-8"))
        monitors = dd.get("monitors") or []
        monitors_count = len(monitors)
        for mon in monitors:
            for req in ("name", "type", "query", "message"):
                if req not in mon:
                    errors.append(f"{dd_mon}: monitor missing '{req}'")

    spl_file = configs_dir / "splunk" / "security_alerts.spl"
    if spl_file.is_file():
        files_checked += 1
        spl_text = spl_file.read_text(encoding="utf-8")
        spl_count = spl_text.count("index=")
        if spl_count == 0:
            errors.append(f"{spl_file}: contains no SPL index= queries")

    rules_file = configs_dir / "response_rules.yaml"
    if rules_file.is_file():
        files_checked += 1
        rules = yaml.safe_load(rules_file.read_text(encoding="utf-8"))
        if not isinstance(rules, dict) or "slo_thresholds" not in rules or "routing" not in rules:
            errors.append(f"{rules_file}: must contain 'slo_thresholds' and 'routing'")

    if files_checked == 0:
        errors.append(f"No recognized observability config files found under {configs_dir}")

    return ConfigValidationResult(
        files_checked=files_checked,
        alarms_count=alarms_count,
        monitors_count=monitors_count,
        spl_queries_count=spl_count,
        errors=errors,
    )
