"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .model import default_model


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishing-url-detector", description="Score URLs for phishing. Nothing is visited.",
        epilog="Exit codes: 0 nothing suspicious, 1 phishing suspected, 2 invalid input.")
    parser.add_argument("urls", nargs="*", help="URLs, or one per line on stdin")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    urls = args.urls or [line.strip() for line in sys.stdin if line.strip()]
    try:
        verdicts = [default_model().predict(url) for url in urls]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([asdict(v) for v in verdicts], indent=2))
    else:
        for v in verdicts:
            label = "PHISHING" if v.phishing else "ok"
            reasons = ", ".join(f"{name}={value:g}" for name, value in v.reasons)
            print(f"{label:<9}{v.score:.2f}  {v.url}\n               {reasons}")
    return int(any(v.phishing for v in verdicts))
