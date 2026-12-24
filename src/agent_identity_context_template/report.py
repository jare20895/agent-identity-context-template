"""JSON and Markdown rendering. Output is deterministic and never contains the original PII."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .validate import Finding

SAFE_BOUNDARY = "Template only; no identity provider integration. Personal data is redacted, not stored."


def render_json(path: str, normalized: Any, findings: list[Finding]) -> str:
    payload = {
        "tool": "agent-identity-context-template",
        "version": __version__,
        "safe_boundary": SAFE_BOUNDARY,
        "file": path,
        "valid": not any(f.severity == "error" for f in findings),
        "summary": {
            "error": sum(f.severity == "error" for f in findings),
            "warning": sum(f.severity == "warning" for f in findings),
        },
        "findings": [
            {"rule": f.rule, "severity": f.severity, "path": f.path, "message": f.message} for f in findings
        ],
        "normalized": normalized,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def render_markdown(path: str, normalized: Any, findings: list[Finding]) -> str:
    valid = not any(f.severity == "error" for f in findings)
    lines = [
        f"# Agent Identity Context: {path}",
        "",
        f"- Valid: {'yes' if valid else 'no'}",
        f"- Errors: {sum(f.severity == 'error' for f in findings)}",
        f"- Warnings: {sum(f.severity == 'warning' for f in findings)}",
        "",
    ]
    if findings:
        lines += ["| Severity | Rule | Path | Message |", "| --- | --- | --- | --- |"]
        lines += [
            f"| {f.severity} | `{f.rule}` | `{f.path}` | {f.message.replace('|', chr(92) + '|')} |"
            for f in findings
        ]
    else:
        lines.append("No findings.")
    lines += [
        "",
        "## Redacted context",
        "",
        "```json",
        json.dumps(normalized, indent=2, sort_keys=True, ensure_ascii=False),
        "```",
        "",
    ]
    lines += [f"_{SAFE_BOUNDARY}_", ""]
    return "\n".join(lines)
