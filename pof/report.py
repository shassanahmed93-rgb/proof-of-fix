"""Self-contained HTML report across all runs in an output folder."""
from __future__ import annotations

import html
import json
from pathlib import Path

from . import outputs

CSS = """
:root{--bg:#0e1116;--card:#161b22;--line:#2a313c;--ink:#e6edf3;--mut:#9aa7b4;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--blue:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 10px}
.sub{color:var(--mut);margin:0 0 24px;max-width:820px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.big{font-size:28px;font-weight:700}
.lbl{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;font-size:13px}th{color:var(--mut);font-weight:600;background:#11161d}
tr:last-child td{border-bottom:0}.pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;white-space:nowrap}
.closed{background:#12361d;color:var(--ok)}.unverified{background:#3b2a07;color:var(--warn)}.opened,.reopened,.deviation-expired{background:#3d1416;color:var(--bad)}
.still-open,.deviation-ignored,.deviation-applied{background:#1c2633;color:var(--blue)}.naive{color:var(--bad);font-weight:600}
code{font:12px ui-monospace,Consolas,monospace;color:var(--mut)}.ok{color:var(--ok)}.bad{color:var(--bad)}
.days{display:grid;grid-template-columns:1fr;gap:12px}
code{word-break:break-all}@media(max-width:900px){table{display:block;overflow-x:auto}}
"""


def esc(x):
    return html.escape(str(x))


def build(out: Path) -> Path:
    state = json.loads((out / "state.json").read_text())
    runs = state["runs"]
    items = state["items"].values()
    per_day = {d: json.loads((out / "runs" / d / "decisions.json").read_text()) for d in runs}
    naive_wrong = sum(x["naive_would_close"] and x["action"] == "unverified" for ds in per_day.values() for x in ds)
    proved = sum(x["action"] == "closed" for ds in per_day.values() for x in ds)
    open_items = sorted((i for i in items if i["status"] == "open"), key=lambda i: i["poam_id"])
    problems = outputs.verify_ledger(out)

    h = [f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
         f"<title>Proof of Fix · ConMon evidence report</title><style>{CSS}</style></head><body><main>",
         "<h1>Proof of Fix</h1><p class=sub>Daily continuous-monitoring run: inventory workbook, Trivy scans and POA&amp;M. "
         "An item closes only when a trusted scan of the deployed asset shows the package upgraded or removed. "
         "A finding that is merely missing is marked unverified, not fixed. Fictional data.</p>",
         "<div class=grid>",
         card(len(runs), "days run"), card(len(open_items), "open POA&amp;M items"), card(proved, "closed with proof"),
         card(naive_wrong, "wrong closures avoided", "bad"),
         card("intact" if not problems else "BROKEN", "evidence ledger", "ok" if not problems else "bad"), "</div>"]

    h.append("<h2>What happened each day</h2><div class=days>")
    for d, ds in per_day.items():
        shown = [x for x in ds if x["action"] != "still-open"]
        h.append(f"<div class=card><b>{esc(d)}</b><table style='margin-top:8px'>")
        for x in shown:
            naive = "<div class=naive>naive pipeline: closed</div>" if x["naive_would_close"] and x["action"] == "unverified" else ""
            h.append(f"<tr><td><span class='pill {esc(x['action'])}'>{esc(x['action'])}</span></td>"
                     f"<td><b>{esc(x['poam_id'])}</b> {esc(x['weakness_id'])}<br><code>{esc(x['asset_id'])}</code></td>"
                     f"<td>{esc(x['reason'])}{naive}</td></tr>")
        h.append("</table></div>")
    h.append("</div>")

    h.append("<h2>Evidence behind each closure</h2><table><tr><th>POA&amp;M</th><th>Asset</th><th>Closed</th><th>Why</th><th>Evidence</th></tr>")
    for i in sorted((i for i in items if i["status"] == "closed"), key=lambda i: i["poam_id"]):
        ev = "<br>".join(f"<code>{esc(k)}: {esc(v if len(str(v)) < 40 else str(v)[:16] + '…')}</code>" for k, v in i["closure_evidence"].items())
        h.append(f"<tr><td><b>{esc(i['poam_id'])}</b><br>{esc(i['weakness_id'])}</td><td><code>{esc(i['asset_id'])}</code></td>"
                 f"<td>{esc(i['closed_on'])}</td><td>{esc(i['closure_reason'])}</td><td>{ev}</td></tr>")
    h.append("</table>")

    h.append("<h2>Open POA&amp;M</h2><table><tr><th>POA&amp;M</th><th>Weakness</th><th>Asset</th><th>Risk</th><th>Detected</th><th>Due</th><th>Today's evidence</th></tr>")
    for i in open_items:
        risk = i["original_risk"] + (f" → {i['adjusted_risk']}" if i["adjusted_risk"] else "")
        h.append(f"<tr><td><b>{esc(i['poam_id'])}</b></td><td>{esc(i['weakness_id'])}<br>{esc(i['title'])}</td>"
                 f"<td><code>{esc(i['asset_id'])}</code></td><td>{esc(risk)}</td><td>{esc(i['detected_on'])}</td>"
                 f"<td>{esc(i['due_on'])}</td><td>{esc(i['verification'])}</td></tr>")
    h.append("</table>")

    last = runs[-1]
    cov = json.loads((out / "runs" / last / "scan_coverage.json").read_text())
    h.append(f"<h2>Scan coverage on {esc(last)}</h2><table><tr><th>Asset</th><th>Status</th><th>Detail</th></tr>")
    for c in cov:
        cls = "ok" if c["status"] == "ok" else ("" if c["status"] == "not-scannable" else "bad")
        h.append(f"<tr><td><code>{esc(c['asset_id'])}</code></td><td class={cls}>{esc(c['status'])}</td><td>{esc(c['reason'])}</td></tr>")
    h.append("</table>")

    h.append("<h2>Evidence ledger</h2><p class=sub>Each run records the SHA-256 of its inputs and outputs and the hash of "
             "the run before it. <code>python -m pof verify</code> recomputes everything.</p><table><tr><th>Run</th><th>Outputs</th><th>Hash</th><th>Previous</th></tr>")
    for line in (out / "ledger.jsonl").read_text().splitlines():
        e = json.loads(line)
        h.append(f"<tr><td>{esc(e['as_of'])}</td><td>{len(e['outputs'])} files</td><td><code>{e['hash'][:16]}…</code></td>"
                 f"<td><code>{e['prev'][:16]}…</code></td></tr>")
    h.append("</table>" + ("" if not problems else "<p class=bad>" + "<br>".join(map(esc, problems)) + "</p>"))
    h.append("</main></body></html>")
    p = out / "report.html"
    p.write_text("\n".join(h), encoding="utf-8", newline="\n")
    return p


def card(v, label, cls=""):
    return f"<div class=card><div class='big {cls}'>{esc(v)}</div><div class=lbl>{label}</div></div>"
