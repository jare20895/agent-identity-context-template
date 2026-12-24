# Validation

Run from the project folder on Linux with Python 3.12. Tests and lint ran in a virtualenv with `pip install -e ".[dev]"`. CLI checks ran from a separate fresh virtualenv with a non-editable `pip install .`.

## Commands Run

```bash
pytest -q
ruff check src tests
ruff format --check src tests

agent-identity-context-template examples/valid-context.json --format md          # exit code checked
agent-identity-context-template examples/edge-delegation-outlives-session.json --format md   # exit code checked
agent-identity-context-template examples/invalid-pii-and-wildcard.json --format md --fail-on never
agent-identity-context-template examples/invalid-pii-and-wildcard.json --format md             # exit code checked
agent-identity-context-template examples/valid-context.json /nope.json          # exit code checked
agent-identity-context-template --version
```

## Input Used

- `examples/valid-context.json`: a complete user, session, delegation, and authority document with no problems. Control case.
- `examples/edge-delegation-outlives-session.json`: a valid document whose delegation runs one day past a one-hour session. Warning only.
- `examples/invalid-pii-and-wildcard.json`: an email under `user`, a phone number inside `session.notes`, a `*` delegation scope, and a session whose expiry is before its start. Contains fictional values only.

## Output Produced

### Tests and lint

- `pytest -q`: `18 passed in 0.03s`
- `ruff check src tests`: `All checks passed!`
- `ruff format --check src tests`: `8 files already formatted`

### Valid example

`valid: yes`, 0 errors, 0 warnings, "No findings."

### Warning example

Default `--fail-on error`: exit 0. With `--fail-on warning`: exit 1.

| Severity | Rule | Path | Message |
| --- | --- | --- | --- |
| warning | `delegation-outlives-session` | `delegation.expires_at` | Delegation expires after the session; it should end with the session. |

### Invalid example (`--format md`)

`Valid: no`, 4 errors, 0 warnings:

| Severity | Rule | Path | Message |
| --- | --- | --- | --- |
| error | `wildcard-scope` | `delegation.scopes[0]` | Scope '*' is empty or a wildcard. |
| error | `session-window` | `session` | session.expires_at must be after started_at. |
| error | `pii-value` | `session.notes` | Value looks like an email, SSN, or phone number. |
| error | `pii-key` | `user.email` | Key "email" holds personal data; use an opaque id. |

The redacted block shows `"email": "[REDACTED]"` and `"notes": "[REDACTED]"`. A search of the report for the fictional email address and phone number returned no matches.

### Exit codes (clean install)

| Command | Exit |
| --- | --- |
| `valid-context.json` | 0 |
| `edge-delegation-outlives-session.json` (default) | 0 |
| `edge-delegation-outlives-session.json --fail-on warning` | 1 |
| `invalid-pii-and-wildcard.json --fail-on never` | 0 |
| `invalid-pii-and-wildcard.json` (default) | 1 |
| `valid-context.json /nope.json` | 2, with `/nope.json: [Errno 2] No such file or directory` on stderr; the valid file is still reported |

## Why This Demonstrates Correct Behavior

- The valid document produces no findings, so the rules do not fire on correct input.
- Each invalid rule fires once at the path that caused it, and the messages name the key or path without repeating the personal value.
- Personal data is redacted in the output and absent from the report text, which is the boundary the README promises.
- Exit codes follow the contract: findings at or above the threshold return 1, and unreadable input returns 2.

## Not Verified

- Expired sessions are not detected, because the tool does not compare against the current time (see `issues.md`).
- Real identity provider integration is out of scope and was not tested.
- Phone formats without a leading `+` are not covered (see `issues.md`).
