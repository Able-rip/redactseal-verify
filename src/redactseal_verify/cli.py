"""redactseal-verify: read-only redaction verification CLI.

Never modifies the input file, never uploads anything, no telemetry.
Reports hash terms instead of echoing them, so a report cannot itself leak.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import verify


def _load_terms(args):
    terms = list(args.term)
    if args.terms_file:
        text = args.terms_file.read_text(encoding="utf-8")
        terms += [ln.strip() for ln in text.splitlines()
                  if ln.strip() and not ln.strip().startswith("#")]
    return terms


def _render_text(report):
    lines = [
        "verdict: " + report["verdict"],
        "file_sha256: " + report["file_sha256"],
        "file_bytes: %d  terms_checked: %d  flate_streams_decompressed: %d" % (
            report["file_bytes"], report["terms_checked"],
            report["flate_streams_decompressed"]),
    ]
    for f in report["findings"]:
        lines.append("[%s] %s - %s %s" % (
            f["severity"].upper(), f["code"], f["message"],
            json.dumps(f["detail"], ensure_ascii=False) if f["detail"] else ""))
    lines.append("limitations:")
    lines += ["  - " + item for item in report["limitations"]]
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="redactseal-verify",
        description="Read-only check that listed terms are absent from a "
                    "redacted PDF. Never modifies files, never uploads.")
    p.add_argument("--version", action="version",
                   version="redactseal-verify " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="Verify a PDF against a term list")
    v.add_argument("pdf", type=Path)
    v.add_argument("--term", action="append", default=[],
                   help="Sensitive term that must be absent (repeatable)")
    v.add_argument("--terms-file", type=Path,
                   help="UTF-8 file, one term per line, # comments allowed. "
                        "Keep this file private: it lists what you removed.")
    v.add_argument("--format", choices=["json", "text"], default="json",
                   help="Report format (default: json)")
    v.add_argument("--out", type=Path,
                   help="Write the report to this path instead of stdout")
    args = p.parse_args(argv)

    if not args.pdf.is_file():
        print(json.dumps({"error": "file_not_found", "path": str(args.pdf)}))
        return 2
    try:
        terms = _load_terms(args)
    except OSError as exc:
        print(json.dumps({"error": "terms_file_unreadable", "detail": str(exc)}))
        return 2
    try:
        data = args.pdf.read_bytes()
    except OSError as exc:
        print(json.dumps({"error": "file_unreadable", "detail": str(exc)}))
        return 2

    report = verify(data, terms)
    report = {"tool": "redactseal-verify", "tool_version": __version__, **report}
    text = (json.dumps(report, indent=2, ensure_ascii=False)
            if args.format == "json" else _render_text(report))
    if args.out:
        try:
            args.out.write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            print(json.dumps({"error": "out_unwritable", "detail": str(exc)}))
            return 2
    else:
        print(text)
    return 0 if report["verdict"] != "FAIL" else 1


if __name__ == "__main__":
    sys.exit(main())
