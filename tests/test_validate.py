import copy

from agent_identity_context_template.validate import redact, validate

BASE = {
    "user": {"id": "usr_1", "roles": ["analyst"]},
    "session": {"id": "ses_1", "started_at": "2026-10-22T09:00:00Z", "expires_at": "2026-10-22T17:00:00Z"},
}


def rules(doc):
    return [(f.rule, f.severity, f.path) for f in validate(doc)[1]]


def test_minimal_valid_document_has_no_findings():
    assert rules(BASE) == []


def test_missing_required_fields_are_errors():
    doc = copy.deepcopy(BASE)
    del doc["user"]["id"]
    doc["session"]["id"] = ""
    assert rules(doc) == [("missing-field", "error", "session.id"), ("missing-field", "error", "user.id")]


def test_non_object_document_is_rejected():
    assert rules([1, 2]) == [("missing-field", "error", "(root)")]


def test_invalid_and_inverted_session_windows():
    doc = copy.deepcopy(BASE)
    doc["session"]["started_at"] = "yesterday"
    assert ("invalid-timestamp", "error", "session.started_at") in rules(doc)
    inverted = copy.deepcopy(BASE)
    inverted["session"]["expires_at"] = "2026-10-22T08:00:00Z"
    assert ("session-window", "error", "session") in rules(inverted)


def test_empty_delegation_requires_scopes_and_parties():
    doc = copy.deepcopy(BASE)
    doc["delegation"] = {"delegated_by": "usr_1", "delegate": "agent", "scopes": []}
    assert ("empty-delegation", "error", "delegation.scopes") in rules(doc)
    doc["delegation"] = {"scopes": ["reports:read"]}
    assert ("empty-delegation", "error", "delegation.delegated_by") in rules(doc)


def test_wildcard_scopes_are_errors_including_namespaced_wildcards():
    doc = copy.deepcopy(BASE)
    doc["delegation"] = {"delegated_by": "u", "delegate": "a", "scopes": ["*", "reports:*", "reports:read"]}
    found = [f for f in validate(doc)[1] if f.rule == "wildcard-scope"]
    assert [f.path for f in found] == ["delegation.scopes[0]", "delegation.scopes[1]"]


def test_delegation_outliving_session_is_a_warning():
    doc = copy.deepcopy(BASE)
    doc["delegation"] = {
        "delegated_by": "u",
        "delegate": "a",
        "scopes": ["x:read"],
        "expires_at": "2026-10-23T09:00:00Z",
    }
    assert ("delegation-outlives-session", "warning", "delegation.expires_at") in rules(doc)


def test_pii_keys_are_redacted_and_reported_by_key_name_only():
    doc = copy.deepcopy(BASE)
    doc["user"]["email"] = "pat@example.org"
    normalized, findings = validate(doc)
    assert normalized["user"]["email"] == "[REDACTED]"
    (finding,) = [f for f in findings if f.rule == "pii-key"]
    assert finding.path == "user.email"
    assert "pat@example.org" not in finding.message


def test_pii_values_are_detected_in_any_field():
    doc = copy.deepcopy(BASE)
    doc["session"]["notes"] = "Call +1 555 010 0199 or write to pat@example.org"
    doc["user"]["badge"] = "123-45-6789"
    normalized, findings = validate(doc)
    assert normalized["session"]["notes"] == "[REDACTED]"
    assert [f.rule for f in findings].count("pii-value") == 2


def test_timestamps_are_not_mistaken_for_phone_numbers():
    normalized, findings = validate(BASE)
    assert findings == []
    assert normalized["session"]["expires_at"] == "2026-10-22T17:00:00Z"


def test_redact_returns_copy_and_leaves_input_untouched():
    doc = {"user": {"email": "a@b.co"}}
    redact(doc)
    assert doc["user"]["email"] == "a@b.co"
