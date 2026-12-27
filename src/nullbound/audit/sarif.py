"""SARIF 2.1.0 and OCSF (class_uid 2004, category_uid 2) security telemetry exporters."""

from __future__ import annotations

import time
from collections.abc import Sequence

from nullbound import __version__
from nullbound.types import Finding, Severity

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}
_OCSF_SEVERITY_ID: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


def findings_to_sarif(
    findings: Sequence[Finding],
    *,
    tool_name: str = "nullbound",
) -> dict[str, object]:
    """Export findings as strict SARIF 2.1.0 JSON ready for GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    for f in findings:
        if f.rule_id not in rules_by_id:
            tags = [f.layer.value]
            if f.owasp_asi:
                tags.append(f"OWASP-{f.owasp_asi}")
            if f.owasp_llm:
                tags.append(f"OWASP-{f.owasp_llm}")
            if f.nist_tenet:
                tags.append(f"NIST-{f.nist_tenet}")
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation or f.detail},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                "properties": {"tags": tags},
            }
        uri = f.location or "runtime://nullbound"
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.detail},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
                "properties": {
                    "layer": f.layer.value,
                    "owasp_asi": f.owasp_asi,
                    "owasp_llm": f.owasp_llm,
                    "nist_tenet": f.nist_tenet,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": __version__,
                        "informationUri": "https://github.com/ZASA4/nullbound",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def findings_to_ocsf(
    findings: Sequence[Finding],
    *,
    activity_id: int = 1,
) -> list[dict[str, object]]:
    """Export findings as OCSF Detection Finding records (class_uid 2004, category_uid 2)."""
    now_ms = int(time.time() * 1000)
    records: list[dict[str, object]] = []
    for f in findings:
        records.append(
            {
                "class_uid": 2004,
                "category_uid": 2,
                "activity_id": activity_id,
                "type_uid": 2004 * 100 + activity_id,
                "severity_id": _OCSF_SEVERITY_ID[f.severity],
                "severity": f.severity.value,
                "time": now_ms,
                "message": f.detail,
                "metadata": {
                    "product": {"name": "nullbound", "version": __version__},
                    "version": "1.1.0",
                },
                "finding_info": {
                    "uid": f.rule_id,
                    "title": f.title,
                    "desc": f.detail,
                    "types": [f.layer.value],
                },
                "resources": [{"name": f.location or "runtime"}],
                "unmapped": {
                    "owasp_asi": f.owasp_asi,
                    "owasp_llm": f.owasp_llm,
                    "nist_tenet": f.nist_tenet,
                },
            }
        )
    return records
