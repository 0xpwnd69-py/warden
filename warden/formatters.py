"""Output formatters for warden findings."""

from __future__ import annotations

import json
from typing import Sequence

from . import __version__
from .rules import RULES
from .scanner import Finding

_RULES_BY_ID = {rule.id: rule for rule in RULES}

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_RED = "\x1b[31m"
_GREEN = "\x1b[32m"
_YELLOW = "\x1b[33m"
_CYAN = "\x1b[36m"

_SEVERITY_COLOR = {"critical": "\x1b[1;31m", "high": _RED, "medium": _YELLOW}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning"}


def format_text(
    findings: Sequence[Finding],
    files_scanned: int,
    suppressed: int = 0,
    use_color: bool = False,
) -> str:
    """Human-readable report, one block per finding."""

    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if use_color else text

    lines: list[str] = []
    for finding in findings:
        location = f"{finding.path}:{finding.line}:{finding.column}"
        severity = finding.severity.upper()
        header = (
            f"{paint(location, _CYAN)}  "
            f"{paint(severity, _SEVERITY_COLOR.get(finding.severity, _YELLOW))}  "
            f"{paint(finding.rule_id, _BOLD)} - {finding.name}"
        )
        lines.append(header)
        lines.append(f"    {finding.snippet}")
        lines.append(f"    {paint(finding.description, _DIM)}")
        lines.append("")

    note = f" ({suppressed} suppressed by baseline)" if suppressed else ""
    if findings:
        summary = f"warden: {len(findings)} finding(s) in {files_scanned} file(s) scanned{note}"
        lines.append(paint(summary, _RED))
    else:
        summary = f"warden: no secrets found ({files_scanned} file(s) scanned){note}"
        lines.append(paint(summary, _GREEN))
    return "\n".join(lines)


def format_json(findings: Sequence[Finding], files_scanned: int, suppressed: int = 0) -> str:
    """Machine-readable JSON report. Secrets are masked."""
    payload = {
        "version": 1,
        "tool": "warden",
        "toolVersion": __version__,
        "summary": {
            "filesScanned": files_scanned,
            "findings": len(findings),
            "suppressed": suppressed,
        },
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(findings: Sequence[Finding]) -> str:
    """SARIF 2.1.0 report for code scanning dashboards."""
    used_ids: list[str] = []
    for finding in findings:
        if finding.rule_id not in used_ids:
            used_ids.append(finding.rule_id)

    rule_index: dict[str, int] = {}
    sarif_rules: list[dict[str, object]] = []
    for index, rule_id in enumerate(used_ids):
        rule_index[rule_id] = index
        rule = _RULES_BY_ID.get(rule_id)
        name = rule.name if rule else rule_id
        description = rule.description if rule else ""
        level = _SARIF_LEVEL.get(rule.severity if rule else "medium", "warning")
        sarif_rules.append(
            {
                "id": rule_id,
                "name": name.replace(" ", ""),
                "shortDescription": {"text": name},
                "fullDescription": {"text": description},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "severity": rule.severity if rule else "medium",
                    "tags": ["security", "secrets"],
                },
            }
        )

    results: list[dict[str, object]] = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index[finding.rule_id],
                "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {
                    "text": f"{finding.name}: {finding.description} (matched {finding.match})"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                                "snippet": {"text": finding.snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"warden/v1": finding.fingerprint},
                "properties": {"severity": finding.severity, "entropy": finding.entropy},
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "warden",
                        "version": __version__,
                        "informationUri": "https://github.com/0xpwnd69-py/warden",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def _gh_property(value: object) -> str:
    return (
        str(value)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _gh_data(value: object) -> str:
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_github(findings: Sequence[Finding]) -> str:
    """GitHub Actions workflow annotations."""
    lines: list[str] = []
    for finding in findings:
        command = "warning" if finding.severity == "medium" else "error"
        title = f"{finding.severity.upper()} {finding.rule_id}: {finding.name}"
        properties = ",".join(
            [
                f"file={_gh_property(finding.path)}",
                f"line={finding.line}",
                f"col={finding.column}",
                f"title={_gh_property(title)}",
            ]
        )
        message = _gh_data(
            f"{finding.description} Masked match: {finding.match}. Snippet: {finding.snippet}"
        )
        lines.append(f"::{command} {properties}::{message}")
    return "\n".join(lines)
