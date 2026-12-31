"""CLI entry point for the read-only CIS auditor."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .checks_core import Finding, Result
from .controls import CONTROLS
from .report import build_html, compliance_stats, print_terminal


def run_checks() -> list[Finding]:
    findings = []
    for check in CONTROLS:
        try:
            result, detail = check.func()
        except Exception as exc:  # a check must never crash the whole audit
            result, detail = Result.ERROR, f"check raised: {exc}"
        findings.append(Finding(check=check, result=result, detail=detail))
    return findings


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cis-audit",
        description="Read-only CIS Benchmark auditor for Ubuntu/Debian hosts.",
    )
    p.add_argument("--html", help="write an HTML report to this path")
    p.add_argument("--json", help="write raw findings as JSON to this path")
    p.add_argument("--quiet", action="store_true", help="suppress the terminal report")
    return p


def run(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if os.geteuid() != 0 and not args.quiet:
        print("note: not running as root — checks that read /etc/shadow or "
              "`sshd -T` will report MANUAL. Re-run with sudo for full coverage.\n",
              file=sys.stderr)

    findings = run_checks()

    if not args.quiet:
        print_terminal(findings)

    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(build_html(findings))
        print(f"HTML report written to {args.html}")

    if args.json:
        payload = [{
            "id": f.check.id, "title": f.check.title, "category": f.check.category,
            "cis_ref": f.check.cis_ref, "result": f.result.value,
            "detail": f.detail, "remediation": f.check.remediation,
        } for f in findings]
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"stats": compliance_stats(findings), "findings": payload},
                      fh, indent=2)
        print(f"JSON report written to {args.json}")

    # exit code: 0 if no FAILs, 1 if any FAIL (handy for CI)
    return 1 if any(f.result == Result.FAIL for f in findings) else 0


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
