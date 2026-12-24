"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .report import render_json, render_markdown
from .validate import validate

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INVALID = 2
SEVERITY_RANK = {"warning": 1, "error": 2}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-identity-context-template",
        description="Validate agent identity context (user, session, delegation, authority) and redact personal data.",
    )
    parser.add_argument("files", nargs="+", type=Path, help="JSON context documents")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--out", type=Path, help="write the report to a file instead of stdout")
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "never"),
        default="error",
        help="exit 1 when a finding at or above this severity exists (default: error)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    reports: list[str] = []
    failed_to_read = False
    worst = 0
    for path in args.files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"agent-identity-context-template: {path}: {exc}", file=sys.stderr)
            failed_to_read = True
            continue
        normalized, findings = validate(doc)
        for finding in findings:
            worst = max(worst, SEVERITY_RANK[finding.severity])
        render = render_json if args.format == "json" else render_markdown
        reports.append(render(path.as_posix(), normalized, findings))

    report = (
        "\n".join(reports)
        if args.format == "md"
        else (reports[0] if len(reports) == 1 else "[" + ",".join(r.rstrip("\n") for r in reports) + "]\n")
    )
    if args.out:
        args.out.write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)

    if failed_to_read:
        return EXIT_INVALID
    if args.fail_on != "never" and worst >= SEVERITY_RANK[args.fail_on]:
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
