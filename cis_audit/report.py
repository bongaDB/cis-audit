"""Terminal (colored) and HTML reporting for audit findings."""
from __future__ import annotations

import html
import sys
from collections import defaultdict
from datetime import datetime, timezone

from .checks_core import Finding, Result

_COLOR = {
    Result.PASS: "\033[92m",
    Result.FAIL: "\033[91m",
    Result.MANUAL: "\033[93m",
    Result.ERROR: "\033[90m",
}
_RESET = "\033[0m"


def _use_color() -> bool:
    return sys.stdout.isatty()


def compliance_stats(findings: list[Finding]) -> dict:
    """Compliance % counts only automatable checks (PASS / FAIL); MANUAL and
    ERROR are reported separately so they don't distort the score."""
    counts = defaultdict(int)
    for f in findings:
        counts[f.result] += 1
    scored = counts[Result.PASS] + counts[Result.FAIL]
    pct = (counts[Result.PASS] / scored * 100) if scored else 0.0
    return {
        "total": len(findings),
        "pass": counts[Result.PASS],
        "fail": counts[Result.FAIL],
        "manual": counts[Result.MANUAL],
        "error": counts[Result.ERROR],
        "scored": scored,
        "compliance_pct": round(pct, 1),
    }


def by_category(findings: list[Finding]) -> dict[str, dict]:
    cats: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        cats[f.check.category].append(f)
    return {cat: compliance_stats(fs) for cat, fs in sorted(cats.items())}


def print_terminal(findings: list[Finding]) -> None:
    color = _use_color()

    def c(res, text):
        return f"{_COLOR[res]}{text}{_RESET}" if color else text

    print("\n" + ("=" * 70))
    print("  CIS Benchmark Audit — read-only")
    print("=" * 70)

    cur_cat = None
    for f in findings:
        if f.check.category != cur_cat:
            cur_cat = f.check.category
            print(f"\n[{cur_cat}]")
        tag = c(f.result, f"{f.result.value:6}")
        print(f"  {tag} {f.check.id:10} {f.check.title}")
        if f.result in (Result.FAIL, Result.MANUAL, Result.ERROR):
            print(f"         {f.detail}")

    s = compliance_stats(findings)
    print("\n" + "-" * 70)
    print(f"  Compliance: {c(Result.PASS, str(s['compliance_pct']) + '%')} "
          f"({s['pass']}/{s['scored']} scored checks passed)")
    print(f"  {c(Result.PASS,'PASS')} {s['pass']}   "
          f"{c(Result.FAIL,'FAIL')} {s['fail']}   "
          f"{c(Result.MANUAL,'MANUAL')} {s['manual']}   "
          f"{c(Result.ERROR,'ERROR')} {s['error']}")
    print("-" * 70 + "\n")


def build_html(findings: list[Finding]) -> str:
    s = compliance_stats(findings)
    cats = by_category(findings)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    badge = {"PASS": "#2e9e4f", "FAIL": "#d7352a", "MANUAL": "#d9a400", "ERROR": "#777"}

    cat_rows = "".join(
        f"<tr><td>{html.escape(cat)}</td><td>{st['compliance_pct']}%</td>"
        f"<td>{st['pass']}</td><td>{st['fail']}</td>"
        f"<td>{st['manual']}</td><td>{st['error']}</td></tr>"
        for cat, st in cats.items()
    )

    rows = []
    for f in findings:
        col = badge[f.result.value]
        rows.append(
            f"<tr class='r-{f.result.value.lower()}'>"
            f"<td><span class='pill' style='background:{col}'>{f.result.value}</span></td>"
            f"<td class='mono'>{html.escape(f.check.id)}</td>"
            f"<td>{html.escape(f.check.title)}</td>"
            f"<td>{html.escape(f.check.category)}</td>"
            f"<td class='detail'>{html.escape(f.detail)}</td>"
            f"<td class='detail'>{html.escape(f.check.remediation)}</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CIS Audit Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 24px; background:#f6f7f9; color:#1c1c22; }}
  h1 {{ font-size: 22px; margin:0 0 4px; }}
  .sub {{ color:#666; font-size:13px; margin-bottom:20px; }}
  .cards {{ display:flex; gap:16px; flex-wrap:wrap; margin-bottom:24px; }}
  .card {{ background:#fff; border-radius:10px; padding:16px 20px; box-shadow:0 1px 3px rgba(0,0,0,.08); }}
  .card b {{ font-size:28px; display:block; }}
  .big {{ font-size:40px; }}
  table {{ border-collapse:collapse; width:100%; background:#fff; border-radius:10px; overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,.08); margin-bottom:24px; }}
  th, td {{ text-align:left; padding:8px 12px; border-bottom:1px solid #eee; font-size:13px; vertical-align:top; }}
  th {{ background:#2b2b38; color:#fff; }}
  .pill {{ color:#fff; padding:2px 8px; border-radius:10px; font-size:11px; font-weight:600; }}
  .mono {{ font-family: ui-monospace, monospace; }}
  .detail {{ color:#555; }}
  tr.r-fail td {{ background:#fff5f4; }}
</style></head>
<body>
  <h1>CIS Benchmark Audit Report</h1>
  <div class="sub">Read-only audit · generated {generated}</div>

  <div class="cards">
    <div class="card"><span class="big" style="color:#2e9e4f">{s['compliance_pct']}%</span>compliance<br><small>{s['pass']}/{s['scored']} scored</small></div>
    <div class="card"><b style="color:#2e9e4f">{s['pass']}</b>pass</div>
    <div class="card"><b style="color:#d7352a">{s['fail']}</b>fail</div>
    <div class="card"><b style="color:#d9a400">{s['manual']}</b>manual</div>
    <div class="card"><b style="color:#777">{s['error']}</b>error</div>
  </div>

  <h2>By category</h2>
  <table>
    <tr><th>Category</th><th>Compliance</th><th>Pass</th><th>Fail</th><th>Manual</th><th>Error</th></tr>
    {cat_rows}
  </table>

  <h2>Findings</h2>
  <table>
    <tr><th>Result</th><th>CIS ID</th><th>Check</th><th>Category</th><th>Detail</th><th>Remediation</th></tr>
    {''.join(rows)}
  </table>
</body></html>
"""
