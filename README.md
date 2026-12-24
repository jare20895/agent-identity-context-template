# agent-identity-context-template

`agent-identity-context-template` is a small, standard-library Python CLI that validates the identity context an agent carries into a workflow: who the user is, the session window, what a delegation grants, and the authority limits. It flags missing or inverted session data, empty or wildcard delegation scopes, and delegations that outlive their session. It also finds personal data in keys and values, and writes a redacted copy of the document.

## Safe Public Boundary

Template only; no identity provider integration. The tool reads local JSON files, makes no network calls, and does not store anything. Personal data is redacted from its output, but the input file still contains it, so keep real context files out of version control.

## Install

```bash
pip install .
# or, for development
pip install -e ".[dev]"
```

Requires Python 3.11+. No runtime dependencies.

## Input Contract

A JSON object with these fields. Only the first four are required.

| Field | Type | Notes |
| --- | --- | --- |
| `user.id` | string | Opaque user identifier, never a name or email. |
| `session.id` | string | Session identifier. |
| `session.started_at` | ISO 8601 timestamp | Must be before `expires_at`. |
| `session.expires_at` | ISO 8601 timestamp | |
| `user.roles` | list of strings | Optional. |
| `session.channel` | string | Optional. |
| `delegation.delegated_by`, `delegation.delegate` | strings | Required when `delegation` is present. |
| `delegation.scopes` | list of strings | Required, non-empty, and no wildcards. |
| `delegation.expires_at` | ISO 8601 timestamp | Optional; should not outlive the session. |
| `authority.allowed_actions`, `denied_actions`, `max_risk` | list / list / string | Optional and passed through. |

## Usage

```bash
agent-identity-context-template FILES... [--format json|md] [--out FILE] [--fail-on error|warning|never]
```

```bash
agent-identity-context-template examples/valid-context.json --format md
agent-identity-context-template examples/*.json --format json --fail-on never --out report.json
```

Run from source without installing:

```bash
PYTHONPATH=src python -m agent_identity_context_template examples/valid-context.json
```

## Rules

| Rule | Severity | Flags |
| --- | --- | --- |
| `missing-field` | error | A required field is missing or empty, or the document is not a JSON object. |
| `invalid-timestamp` | error | A session timestamp that is not ISO 8601. |
| `session-window` | error | `session.expires_at` is not after `session.started_at`. |
| `empty-delegation` | error | A delegation with no scopes, or without `delegated_by` or `delegate`. |
| `wildcard-scope` | error | A scope that is `*`, empty, or ends in `:*`. |
| `pii-key` | error | A key such as `email`, `phone`, `ssn`, `full_name`, `address`, or `ip_address`, at any depth. The key is redacted. |
| `pii-value` | error | A string value that contains an email address, a US SSN (`123-45-6789`), or an international phone number (`+` followed by digits). The value is redacted. |
| `delegation-outlives-session` | warning | `delegation.expires_at` is after `session.expires_at`. |

Findings name the key or path and never repeat the personal value.

## Output

- `--format json` writes `valid`, `summary`, `findings`, and a `normalized` copy with personal data redacted. Keys are sorted, so output is deterministic.
- `--format md` writes a findings table and the redacted context as a fenced JSON block.
- Several files produce a JSON array, one report per file.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above `--fail-on` (default `error`). |
| 1 | At least one finding at or above `--fail-on`. |
| 2 | A file could not be read or parsed as JSON. Other files are still reported. |

## Non-goals

- Verifying that a user, session, or delegation is genuine. That requires an identity provider, which this template does not integrate with.
- Enforcing authority at runtime, or any autonomous action.
- Detecting personal data in free text beyond the three patterns listed above (email, US SSN, international phone).
- Real customer data. The fixtures use fictional values only.

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests
```

See [validation.md](validation.md) for the executed evidence and [issues.md](issues.md) for known defects.
