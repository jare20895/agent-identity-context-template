"""Validation and redaction rules for agent identity context documents."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

REDACTED = "[REDACTED]"

# Keys that must never appear in agent context. Agents should carry opaque ids, not people's details.
PII_KEYS = frozenset(
    {
        "email",
        "phone",
        "phone_number",
        "ssn",
        "social_security_number",
        "date_of_birth",
        "dob",
        "address",
        "street",
        "postal_code",
        "full_name",
        "first_name",
        "last_name",
        "ip",
        "ip_address",
    }
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_INTL_PHONE = re.compile(r"\+\d[\d\s().-]{8,}\d")

REQUIRED = ("user.id", "session.id", "session.started_at", "session.expires_at")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    message: str


def _get(doc: dict[str, Any], dotted: str) -> Any:
    node: Any = doc
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def redact(node: Any, path: str = "", findings: list[Finding] | None = None) -> Any:
    """Return a copy with PII keys and values replaced; append a finding for each one."""
    if findings is None:
        findings = []
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            child_path = f"{path}.{key}" if path else key
            if key.lower() in PII_KEYS:
                findings.append(
                    Finding(
                        "pii-key", "error", child_path, f'Key "{key}" holds personal data; use an opaque id.'
                    )
                )
                out[key] = REDACTED
            else:
                out[key] = redact(value, child_path, findings)
        return out
    if isinstance(node, list):
        return [redact(v, f"{path}[{i}]", findings) for i, v in enumerate(node)]
    if isinstance(node, str) and (_EMAIL.search(node) or _SSN.search(node) or _INTL_PHONE.search(node)):
        findings.append(
            Finding("pii-value", "error", path, "Value looks like an email, SSN, or phone number.")
        )
        return REDACTED
    return node


def validate(doc: Any) -> tuple[Any, list[Finding]]:
    """Return the redacted document and all findings, sorted by path then rule."""
    if not isinstance(doc, dict):
        return {}, [Finding("missing-field", "error", "(root)", "Document must be a JSON object.")]

    findings: list[Finding] = []
    normalized = redact(doc, findings=findings)

    for field in REQUIRED:
        if _get(doc, field) in (None, ""):
            findings.append(
                Finding("missing-field", "error", field, f"Required field `{field}` is missing or empty.")
            )

    started = _parse_time(_get(doc, "session.started_at"))
    expires = _parse_time(_get(doc, "session.expires_at"))
    raw_started = _get(doc, "session.started_at")
    raw_expires = _get(doc, "session.expires_at")
    for field, raw, parsed in (
        ("session.started_at", raw_started, started),
        ("session.expires_at", raw_expires, expires),
    ):
        if raw not in (None, "") and parsed is None:
            findings.append(
                Finding("invalid-timestamp", "error", field, f"`{field}` is not an ISO 8601 timestamp.")
            )
    if started and expires and expires <= started:
        findings.append(
            Finding("session-window", "error", "session", "session.expires_at must be after started_at.")
        )

    delegation = _get(doc, "delegation")
    if delegation is not None:
        scopes = _get(doc, "delegation.scopes")
        if not isinstance(scopes, list) or not scopes:
            findings.append(
                Finding(
                    "empty-delegation",
                    "error",
                    "delegation.scopes",
                    "Delegation must grant at least one scope.",
                )
            )
        else:
            for i, scope in enumerate(scopes):
                if not isinstance(scope, str) or scope.strip() in ("*", "") or scope.endswith(":*"):
                    findings.append(
                        Finding(
                            "wildcard-scope",
                            "error",
                            f"delegation.scopes[{i}]",
                            f"Scope {scope!r} is empty or a wildcard.",
                        )
                    )
        for field in ("delegation.delegated_by", "delegation.delegate"):
            if _get(doc, field) in (None, ""):
                findings.append(Finding("empty-delegation", "error", field, f"Delegation needs `{field}`."))
        delegated_until = _parse_time(_get(doc, "delegation.expires_at"))
        if delegated_until and expires and delegated_until > expires:
            findings.append(
                Finding(
                    "delegation-outlives-session",
                    "warning",
                    "delegation.expires_at",
                    "Delegation expires after the session; it should end with the session.",
                )
            )

    return normalized, sorted(findings, key=lambda f: (f.path, f.rule))
