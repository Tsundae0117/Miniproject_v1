"""
view_db.py : turns the scanner database into ONE self-contained HTML page you can open in any
browser. No installs, no internet, nothing leaves your computer. Use it instead of (or alongside)
DB Browser for SQLite.

Usage:
    python view_db.py                  # reads vulnscan.db, writes db_viewer.html, opens it
    python view_db.py --scan 1         # show a specific scan instead of the latest
    python view_db.py --db other.db --out report.html --no-open

The database is opened READ-ONLY for the raw table view, and this script never changes it.
Every value is HTML-escaped before it is written to the page.
"""

from __future__ import annotations

import argparse
import math
import sqlite3
import sys
import webbrowser
from datetime import datetime, timezone
from html import escape as esc
from pathlib import Path
from typing import Optional

import db
import queries as q

RISK_COLORS = {
    "Critical": "#b3261e", "High": "#d9650b", "Medium": "#b58900", "Low": "#2a6fb0",
    "Clean": "#2e7d32", "Partially checked": "#8a8f98", "Not checked": "#5f6368",
}
MAX_RAW_ROWS = 200


def badge(risk: str) -> str:
    color = RISK_COLORS.get(risk, "#5f6368")
    return f'<span class="badge" style="border-color:{color}">{esc(str(risk))}</span>'


def cell(value) -> str:
    return '<span class="muted">NULL</span>' if value is None else esc(str(value))


def table(headers: list[str], rows: list[list[str]], empty: str = "Nothing to show.") -> str:
    """rows hold ALREADY-SAFE html strings (use cell()/badge()/esc())."""
    if not rows:
        return f'<p class="muted">{esc(empty)}</p>'
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


# ---------------------------------------------------------------------
# SVG pieces (inline, no libraries)
# ---------------------------------------------------------------------
def network_svg(hosts: list[dict]) -> str:
    w, h, cx, cy = 720, 460, 360, 230
    radius = 165 if len(hosts) > 1 else 0
    parts = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Network map of discovered hosts" '
             f'class="map">']
    nodes = []
    for i, host in enumerate(hosts):
        angle = -math.pi / 2 + 2 * math.pi * i / max(len(hosts), 1)
        nodes.append((cx + radius * math.cos(angle), cy + radius * math.sin(angle), host))
    for x, y, host in nodes:
        dash = ' stroke-dasharray="5 4"' if host["risk"] in ("Not checked", "Partially checked") else ""
        parts.append(f'<line x1="{cx}" y1="{cy}" x2="{x:.0f}" y2="{y:.0f}" class="edge"{dash}/>')
    parts.append(f'<rect x="{cx-42}" y="{cy-18}" width="84" height="36" rx="8" class="scanner"/>'
                 f'<text x="{cx}" y="{cy+5}" text-anchor="middle" class="scannertxt">Scanner</text>')
    for x, y, host in nodes:
        color = RISK_COLORS.get(host["risk"], "#5f6368")
        fill = color if host["risk"] not in ("Not checked", "Partially checked") else "var(--bg)"
        dash = ' stroke-dasharray="4 3"' if host["risk"] in ("Not checked", "Partially checked") else ""
        label = host["hostname"] or host["ip"]
        parts.append(
            f'<g><title>{esc(host["ip"])}: {esc(host["risk"])}, {host["open_ports"]} open ports, '
            f'{host["finding_count"]} findings, {host["not_checked_count"]} not checked</title>'
            f'<circle cx="{x:.0f}" cy="{y:.0f}" r="22" fill="{fill}" stroke="{color}" stroke-width="3"{dash}/>'
            f'<text x="{x:.0f}" y="{y-30:.0f}" text-anchor="middle" class="nlabel">{esc(label)}</text>'
            f'<text x="{x:.0f}" y="{y+39:.0f}" text-anchor="middle" class="nrisk">{esc(host["risk"])}</text></g>')
    parts.append("</svg>")
    return "".join(parts)


def trend_svg(points: list[dict]) -> str:
    if not points:
        return '<p class="muted">No completed scans yet.</p>'
    w, h, left, bottom, top = 640, 280, 52, 50, 24
    ymax = max(max(p["failed_total"] for p in points), 1)
    ymax = ymax + (ymax % 2)  # even top value
    def xpos(i): return left + (w - left - 30) * (i / max(len(points) - 1, 1)) if len(points) > 1 else (w + left) / 2
    def ypos(v): return h - bottom - (h - bottom - top) * v / ymax
    s = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Failed findings per scan" class="trend">']
    for t in range(0, ymax + 1, max(ymax // 4, 1)):
        s.append(f'<line x1="{left}" y1="{ypos(t):.0f}" x2="{w-20}" y2="{ypos(t):.0f}" class="grid"/>'
                 f'<text x="{left-8}" y="{ypos(t)+4:.0f}" text-anchor="end" class="axis">{t}</text>')
    coords = " ".join(f"{xpos(i):.0f},{ypos(p['failed_total']):.0f}" for i, p in enumerate(points))
    if len(points) > 1:
        s.append(f'<polyline points="{coords}" class="line"/>')
    for i, p in enumerate(points):
        s.append(f'<circle cx="{xpos(i):.0f}" cy="{ypos(p["failed_total"]):.0f}" r="5" class="dot"/>'
                 f'<text x="{xpos(i):.0f}" y="{ypos(p["failed_total"])-10:.0f}" text-anchor="middle" '
                 f'class="val">{p["failed_total"]}</text>'
                 f'<text x="{xpos(i):.0f}" y="{h-bottom+20}" text-anchor="middle" class="axis">'
                 f'Scan {p["scan_id"]}</text>'
                 f'<text x="{xpos(i):.0f}" y="{h-bottom+36}" text-anchor="middle" class="axis">'
                 f'{esc(p["started_at"][:10])}</text>')
    s.append(f'<text x="14" y="{top-8}" class="axis">Failed findings</text></svg>')
    return "".join(s)


# ---------------------------------------------------------------------
# Raw table dump (read-only connection)
# ---------------------------------------------------------------------
def raw_tables(db_path: Path) -> str:
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        names = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        out = []
        for name in names:
            total = conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
            cur = conn.execute(f'SELECT * FROM "{name}" LIMIT {MAX_RAW_ROWS}')
            cols = [d[0] for d in cur.description]
            rows = [[cell(v) for v in r] for r in cur.fetchall()]
            note = f" (showing first {MAX_RAW_ROWS})" if total > MAX_RAW_ROWS else ""
            out.append(f'<details><summary><b>{esc(name)}</b> &middot; {total} rows{note}</summary>'
                       f'{table(cols, rows, "Table is empty.")}</details>')
        return "".join(out)
    finally:
        conn.close()


# ---------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------
CSS = """
:root{--bg:#fff;--fg:#1f2328;--muted:#6a737d;--card:#f6f8fa;--line:#d0d7de;--accent:#185fa5}
@media (prefers-color-scheme:dark){:root{--bg:#14181d;--fg:#e6edf3;--muted:#9aa4af;--card:#1c2229;--line:#333b44;--accent:#6cb0f0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Arial,sans-serif}
header{padding:20px 24px 8px}h1{margin:0;font-size:22px}.sub{color:var(--muted);margin:4px 0 0}
.sample{background:#fff3cd;color:#664d03;border:1px solid #e0c36a;padding:10px 24px;font-weight:600}
nav{display:flex;gap:4px;flex-wrap:wrap;padding:12px 24px 0;border-bottom:1px solid var(--line)}
nav button{background:none;border:0;border-bottom:3px solid transparent;color:var(--muted);padding:8px 12px;font:inherit;cursor:pointer}
nav button.on{color:var(--fg);border-color:var(--accent);font-weight:600}
main{padding:20px 24px 40px;max-width:1100px}section{display:none}section.on{display:block}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:12px 0 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:26px}.card span{color:var(--muted);font-size:13px}
h2{font-size:18px;margin:22px 0 8px}.muted{color:var(--muted)}.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--card);position:sticky;top:0}
.badge{display:inline-block;border:2px solid;border-radius:999px;padding:0 9px;font-size:12.5px;white-space:nowrap}
.note{background:var(--card);border-left:4px solid var(--accent);padding:8px 12px;margin:10px 0;border-radius:4px}
details{border:1px solid var(--line);border-radius:8px;margin:8px 0;padding:8px 12px}summary{cursor:pointer}
svg.map,svg.trend{width:100%;max-width:720px;height:auto;display:block}
.edge{stroke:var(--muted);stroke-width:1.5}.scanner{fill:var(--accent)}.scannertxt{fill:#fff;font-size:13px;font-weight:600}
.nlabel{fill:var(--fg);font-size:12px}.nrisk{fill:var(--muted);font-size:11px}
.grid{stroke:var(--line)}.axis{fill:var(--muted);font-size:11px}.val{fill:var(--fg);font-size:12px;font-weight:600}
.line{fill:none;stroke:var(--accent);stroke-width:2.5}.dot{fill:var(--accent)}
code{background:var(--card);padding:1px 5px;border-radius:4px;font-size:13px}
"""

JS = """
const btns=[...document.querySelectorAll('nav button')],secs=[...document.querySelectorAll('section')];
function show(id){btns.forEach(b=>b.classList.toggle('on',b.dataset.t===id));secs.forEach(s=>s.classList.toggle('on',s.id===id));}
btns.forEach(b=>b.onclick=()=>show(b.dataset.t));show('overview');
"""


def build_page(db_path: Path, scan_id: Optional[int]) -> str:
    sid = scan_id or q.latest_scan_id(db_path, completed_only=False)
    if sid is None:
        raise SystemExit("The database has no scans yet. Run seed_data.py or a real scan first.")
    summary = q.scan_summary(sid, db_path)
    hosts_comp = {r["ip"]: r for r in q.host_compliance(sid, db_path)}
    hosts_map = q.network_map(sid, db_path)
    found = q.findings(sid, db_path=db_path)
    log = q.scan_log(sid, db_path)
    prev = q.previous_scan_id(sid, db_path)
    cmp_ = q.compare_scans(prev, sid, db_path) if prev else None
    trend = q.trend(db_path)
    sev = summary["failed_by_severity"]

    cards = "".join(f'<div class="card"><b>{v}</b><span>{esc(k)}</span></div>' for k, v in [
        ("Hosts found", summary["hosts_found"]), ("Reachable", summary["hosts_reachable"]),
        ("Hosts checked", summary["hosts_checked"]), ("Rules applied", summary["rules_applied"]),
        ("Passed", summary["passed"]), ("Failed (findings)", summary["failed"]),
        ("Not checked", summary["not_checked"] + summary["error"])])
    sev_cards = "".join(f'<div class="card"><b>{v}</b><span>{badge(k)}</span></div>' for k, v in sev.items())
    history = table(
        ["Scan", "Started (UTC)", "Status", "Scope", "Sample?"],
        [[cell(s["id"]), cell(s["started_at"]), cell(s["status"]), cell(s["scope"]),
          "Yes" if s["is_sample"] else "No"] for s in q.list_scans(db_path)])

    host_rows = []
    for m in hosts_map:
        c = hosts_comp[m["ip"]]
        comp = "n/a" if c["compliance_pct"] is None else f'{c["compliance_pct"]}%'
        cov = "n/a" if c["coverage_pct"] is None else f'{c["coverage_pct"]}%'
        host_rows.append([cell(m["ip"]), cell(m["hostname"]), badge(m["risk"]), esc(comp), esc(cov),
                          cell(m["open_ports"]), cell(m["finding_count"]), cell(m["not_checked_count"]),
                          cell(c["winrm_status"])])
    hosts_html = table(["IP", "Hostname", "Risk", "Compliance", "Coverage", "Open ports",
                        "Findings", "Not checked", "WinRM"], host_rows)

    find_html = table(
        ["Host", "Rule", "Title", "Severity", "Observed", "Expected", "Suggested fix"],
        [[cell(f["ip"]), cell(f["rule_id"]), cell(f["title"]), badge(f["severity"]),
          cell(f["observed_value"]), cell(f["expected_value"]), f'<code>{esc(str(f["remediation"]))}</code>']
         for f in found], "No failed checks in this scan.")

    unchecked = []
    for m in hosts_map:
        d = q.host_details(sid, m["ip"], db_path)
        for r in d["results"]:
            if r["status"] in ("not_checked", "error"):
                unchecked.append([cell(m["ip"]), cell(r["rule_id"]), cell(r["status"]),
                                  cell(r["reason_not_checked"])])
    unchecked_html = table(["Host", "Rule", "Status", "Reason"], unchecked, "Every rule was evaluated.")

    if cmp_ is None:
        cmp_html = '<p class="muted">There is no earlier completed scan to compare with.</p>'
    else:
        labels = [("new", "NEW since scan %d" % prev), ("fixed", "FIXED (now passes)"),
                  ("unchanged", "UNCHANGED"), ("not_verified", "NOT VERIFIED (could not re-check)"),
                  ("newly_checked", "NEWLY CHECKED (failed, previously not checked)")]
        cmp_html = f"<p>Scan {prev} &rarr; Scan {sid}</p>" + "".join(
            f"<h2>{esc(lbl)} ({len(cmp_[k])})</h2>" + table(
                ["Host", "Rule", "Title", "Severity", "Observed"],
                [[cell(i["ip"]), cell(i["rule_id"]), cell(i["title"]), badge(i["severity"] or "Low")
                  if i["severity"] else cell(None), cell(i["observed_value"])] for i in cmp_[k]], "None.")
            for k, lbl in labels)

    log_html = table(["Host", "Level", "Message", "Time (UTC)"],
                     [[cell(r["host_ip"]), cell(r["level"]), cell(r["message"]), cell(r["logged_at"])]
                      for r in log], "No log lines.")

    sample_banner = ('<div class="sample">SAMPLE DATA: these results come from seed_data.py, '
                     'not from a real scan.</div>' if summary["is_sample"] else "")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    legend = " ".join(badge(k) for k in RISK_COLORS)

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Scanner Database Viewer</title><style>{CSS}</style></head><body>
<header><h1>Windows Vulnerability &amp; Network Scanner: Database Viewer</h1>
<p class="sub">Scan {sid} &middot; scope {esc(summary["scope"])} &middot; started {esc(summary["started_at"])}
&middot; page generated {esc(now)} &middot; read-only snapshot of <code>{esc(db_path.name)}</code></p></header>
{sample_banner}
<nav>
<button data-t="overview">Overview</button><button data-t="hosts">Hosts &amp; map</button>
<button data-t="findings">Findings</button><button data-t="unchecked">Not checked</button>
<button data-t="compare">Compare scans</button><button data-t="trend">Trend</button>
<button data-t="raw">Raw tables</button></nav>
<main>
<section id="overview"><h2>Scan summary</h2><div class="cards">{cards}</div>
<h2>Failed findings by project severity</h2><div class="cards">{sev_cards}</div>
<div class="note">Severity is the project's own scale, not CVSS. "Not checked" is never counted as passed.</div>
<h2>Scan history</h2>{history}<h2>Scan log</h2>{log_html}</section>
<section id="hosts"><h2>Network map (discovered hosts)</h2>{network_svg(hosts_map)}
<p class="muted">Logical view: scanner to each discovered host. It does not show real cabling or routers.
Dashed outline = could not be fully checked.</p><p>{legend}</p>
<h2>Per-host results</h2>{hosts_html}
<div class="note">Compliance = passed / (passed + failed). Coverage = share of rules that could be evaluated.
Read them together: 100% compliance with low coverage means little was actually checked.</div></section>
<section id="findings"><h2>Findings (failed checks)</h2>{find_html}</section>
<section id="unchecked"><h2>Checks that could not run</h2>
<p class="muted">These are reported as not checked, never as secure.</p>{unchecked_html}</section>
<section id="compare"><h2>Scan comparison</h2>{cmp_html}</section>
<section id="trend"><h2>Failed findings per scan</h2>{trend_svg(trend)}</section>
<section id="raw"><h2>Raw database tables</h2><p class="muted">Same data you would see in DB Browser for SQLite.</p>
{raw_tables(db_path)}</section>
</main><script>{JS}</script></body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Export the scanner database to a single HTML page.")
    ap.add_argument("--db", default=str(db.DEFAULT_DB_PATH), help="database file")
    ap.add_argument("--out", default="db_viewer.html", help="output HTML file")
    ap.add_argument("--scan", type=int, default=None, help="scan id (default: latest)")
    ap.add_argument("--no-open", action="store_true", help="do not open the browser")
    args = ap.parse_args()

    db_path = Path(args.db)
    if not db_path.exists():
        print(f"Database not found: {db_path}\nCreate sample data first:  python seed_data.py")
        return 1
    out = Path(args.out)
    out.write_text(build_page(db_path, args.scan), encoding="utf-8")
    print(f"Wrote {out.resolve()}")
    if not args.no_open:
        webbrowser.open(out.resolve().as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
