"""Run after hunt.py:  python starter/make_report.py
First run creates finding.txt. Fill it in, run again, open report.html and print to PDF."""
import csv, html
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
TEXT = KIT / "finding.txt"
TEMPLATE = """Your name: [ ]

Finding (6 to 8 sentences, in your own words):
[Which device and what is it used for? Which domain? When, in IST, and how many queries?
What pattern did you see? Why is it strange? What innocent explanation did you check?
What would you do next?]
"""

if not TEXT.exists():
    TEXT.write_text(TEMPLATE, encoding="utf-8")
    raise SystemExit(f"Created {TEXT}. Fill it in, then run this again.")
finding = TEXT.read_text(encoding="utf-8-sig").strip()
if "[" in finding:
    raise SystemExit("finding.txt still has [ ] placeholders. Replace them first.")


def table(title, name, limit):
    with open(KIT / name, encoding="utf-8", newline="") as f:
        rows = list(csv.reader(f))
    if len(rows) < 2:
        return f"<h2>{title}</h2><p>No rows matched.</p>"
    head = "".join(f"<th>{html.escape(c)}</th>" for c in rows[0])
    body = "".join("<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in r) + "</tr>"
                   for r in rows[1:limit + 1])
    note = f"<p>First {limit} of {len(rows) - 1} rows.</p>" if len(rows) - 1 > limit else ""
    return f"<h2>{title}</h2><table><tr>{head}</tr>{body}</table>{note}"


page = f"""<!doctype html><meta charset="utf-8"><title>Task 3 report</title>
<style>body{{font:11pt sans-serif;margin:2em}} table{{border-collapse:collapse;width:100%;font-size:9pt}}
td,th{{border:1px solid #999;padding:3px 5px;text-align:left;overflow-wrap:anywhere}}
p.f{{white-space:pre-wrap}}</style>
<h1>Task 3: Threat Hunt in DNS Logs</h1>
<p>Method: exact duplicate lines removed, depot times read as IST, IP addresses matched to
device names using DHCP leases and the asset list, known services removed, then checked for
regular timing and long random-looking names.</p>
{table("Top 20 domains", "top_domains.csv", 20)}
{table("Top 10 devices", "top_devices.csv", 10)}
{table("Left after removing known services", "unknown.csv", 25)}
{table("Regular timing", "regular.csv", 15)}
{table("Long random-looking names", "long_names.csv", 15)}
<h2>Finding</h2><p class="f">{html.escape(finding)}</p>"""
(KIT / "report.html").write_text(page, encoding="utf-8")
print("Saved report.html. Open it, press Ctrl+P (Cmd+P on Mac) and choose Save as PDF.")