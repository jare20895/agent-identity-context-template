# Issues

- [ ] The phone pattern requires a leading `+`, so national formats such as `(020) 7946 0000` are not redacted.
- [ ] The SSN pattern matches any `NNN-NN-NNNN` string, which can also match non-SSN identifiers with that shape.
- [ ] Only `pii-key` checks key names exactly (case-insensitive); a key such as `contact_email` is not caught.
- [ ] `session.started_at` and `expires_at` are not compared against the current time, so an expired session still validates.
