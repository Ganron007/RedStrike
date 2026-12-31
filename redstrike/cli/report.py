"""`redstrike report` — render an engagement deliverable from live state."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from redstrike.reporting.detections import render_detection_exports
from redstrike.reporting.engagement import (
    diff_engagement_bundles,
    load_engagement_bundle,
    render_engagement_diff_markdown,
    render_engagement_json,
    render_engagement_markdown,
)
from redstrike.reporting.html_report import (
    render_engagement_diff_html,
    render_engagement_html,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redstrike report",
        description=(
            "Generate a markdown/JSON/HTML/detections report for an engagement from "
            "state, journal, ledger, and teardown."
        ),
    )
    parser.add_argument("--engage", required=True, help="Engagement id")
    parser.add_argument("--format", choices=["md", "json", "html", "detections"], default="md")
    parser.add_argument("--out", default=None, help="Write to this path (default: stdout)")
    parser.add_argument(
        "--include-secrets",
        action="store_true",
        help="Include raw passwords/hashes (default masks them; incompatible with --diff)",
    )
    parser.add_argument(
        "--diff",
        default=None,
        metavar="PREV",
        help="Compare against a previous engagement id or exported report JSON path",
    )
    parser.add_argument("--ledger-root", dest="ledger_root", default=None)
    return parser


def _load_diff_baseline(value: str, root: Path | None) -> dict:
    candidate = Path(value)
    if candidate.is_file():
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read diff baseline '{value}': {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("diff baseline JSON must be an object")
        return data
    return load_engagement_bundle(value, root=root, include_secrets=False)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.diff and args.include_secrets:
        print("error: --include-secrets cannot be combined with --diff", file=sys.stderr)
        return 2
    if args.diff and args.format == "detections":
        print("error: --diff cannot be combined with --format detections", file=sys.stderr)
        return 2
    root = Path(args.ledger_root) if args.ledger_root else None
    try:
        bundle = load_engagement_bundle(
            args.engage,
            root=root,
            include_secrets=args.include_secrets,
        )
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    bundle["generated_at"] = datetime.now(timezone.utc).isoformat()

    if args.diff:
        try:
            previous = _load_diff_baseline(args.diff, root=root)
        except (FileNotFoundError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        diff = diff_engagement_bundles(bundle, previous)
        if args.format == "json":
            text = json.dumps(diff, indent=2, default=str) + "\n"
        elif args.format == "html":
            text = render_engagement_diff_html(diff) + "\n"
        else:
            text = render_engagement_diff_markdown(diff) + "\n"
    elif args.format == "json":
        text = json.dumps(render_engagement_json(bundle), indent=2, default=str) + "\n"
    elif args.format == "html":
        text = render_engagement_html(bundle) + "\n"
    elif args.format == "detections":
        text = json.dumps(render_detection_exports(bundle), indent=2, default=str) + "\n"
    else:
        text = render_engagement_markdown(bundle) + "\n"

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"report written: {args.out} ({len(text)} bytes)")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
