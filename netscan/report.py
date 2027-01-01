"""Step 4 - Reporting: JSON for machines, a self-contained HTML page for humans.

All scanned text (banners, hostnames, page titles) comes from devices we do
not control, so every value is HTML-escaped before it is put in the page.
"""
import json
import math
from html import escape as e

from .data import CATEGORIES, SEVERITIES

COLORS = {"A": "#2ecc71", "B": "#8bc34a", "C": "#f1c40f", "D": "#e67e22", "F": "#e74c3c"}
SEV_COLORS = {"critical": "#c0392b", "high": "#e74c3c", "medium": "#e67e22", "low": "#f1c40f", "info": "#5dade2"}

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>NetScan report</title><style>
body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1722;color:#dfe6ee;margin:0;padding:24px;line-height:1.5}
h1{margin:0 0 4px}h2{margin-top:36px;border-bottom:1px solid #2a3646;padding-bottom:6px}
.muted{color:#8a99ab;font-size:14px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}
.card{background:#182330;border-radius:10px;padding:14px 20px;min-width:110px}
.card b{display:block;font-size:26px}.host{background:#182330;border-radius:10px;padding:16px 20px;margin:14px 0}
.grade{float:right;font-size:22px;font-weight:700;border-radius:8px;padding:2px 14px;color:#0f1722}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:14px}td,th{text-align:left;padding:5px 10px;border-bottom:1px solid #2a3646}
.f{border-left:4px solid;padding:6px 12px;margin:8px 0;background:#131c27;border-radius:0 6px 6px 0}
.sev{font-size:11px;font-weight:700;text-transform:uppercase;border-radius:4px;padding:1px 7px;color:#0f1722;margin-right:6px}
code{background:#0b1119;padding:1px 5px;border-radius:4px}svg{background:#131c27;border-radius:10px;max-width:100%}
svg text{fill:#dfe6ee;font-size:11px;text-anchor:middle}
.tag{display:inline-block;font-size:11px;border:1px solid #3a4a5e;border-radius:4px;padding:0 6px;margin:0 4px 0 0;color:#a9b8c9}
.kev{background:#c0392b;color:#fff;border-color:#c0392b;font-weight:700}
.todo{background:#182330;border-radius:10px;padding:6px 20px}.todo li{margin:8px 0}
a{color:#7fb3ff}details summary{cursor:pointer;color:#a9b8c9;font-size:13px;margin-top:4px}
.cves td{font-size:13px}
</style></head><body>
<h1>NetScan network audit</h1><div class="muted">Target <code>__TARGET__</code> &middot; __DATE__ &middot; scan took __SECS__s &middot; __LIBRARY__</div>
<div class="cards">__CARDS__</div>
<h2>In plain words</h2>__SUMMARY____CHANGES__
<h2>Network map</h2><div class="muted">Each circle is a device, coloured by its risk grade. Lines show the path to the gateway (router) that links devices together.</div>
__MAP__
<h2>Analyst view: how the devices put each other at risk</h2>__AI__
<h2>Devices</h2>__HOSTS__
<h2>How to read this report</h2>
<table class="muted">
<tr><td><b>Port</b></td><td>A numbered entry point on a device (0-65535). Each network service listens on one: web on 80/443, SSH on 22, Windows sharing on 445.</td></tr>
<tr><td><b>Service / banner</b></td><td>The program behind a port. Many introduce themselves with a greeting (banner) that reveals their name and version.</td></tr>
<tr><td><b>CVE</b></td><td>"Common Vulnerabilities and Exposures": the worldwide ID for a known security bug, e.g. CVE-2021-41773. Click one to read the official entry.</td></tr>
<tr><td><b>CVSS</b></td><td>Severity score of a CVE from 0 to 10. 9-10 critical, 7-8.9 high, 4-6.9 medium, below 4 low.</td></tr>
<tr><td><span class="tag kev">ACTIVELY EXPLOITED</span></td><td>The CVE is on CISA's Known Exploited Vulnerabilities list: criminals and state hackers really use it. Fix these first.</td></tr>
<tr><td><b>Confidence</b></td><td><i>confirmed</i>: observed directly (the port is open, the login worked without a password).
<i>likely</i>: the software version falls in a vulnerable range (verify, because Linux distributions sometimes fix bugs without changing the version).
<i>possible</i>: the product is present and has a history of serious flaws, but hides its version.</td></tr>
<tr><td><b>End-of-life (EOL)</b></td><td>Software the vendor no longer updates. Every new bug stays open forever.</td></tr>
<tr><td><b>Entry point / attack path</b></td><td>Where an attacker would get in first, and how they could then move from device to device ("lateral movement").</td></tr>
<tr><td><b>Grade</b></td><td>A (nothing found) to F (serious exposure), from the weighted sum of findings. Actively exploited CVEs count as critical.</td></tr>
</table>
<p class="muted">A finding is a <i>lead to verify</i>, not proof of compromise. Scan only networks you own or are authorised to test.</p>
</body></html>"""


def topology_svg(hosts):
    n = max(len(hosts), 1)
    r = max(170, n * 14)
    size = 2 * r + 160
    c = size / 2
    gw = next((h for h in hosts if h.get("is_gateway")), None)
    others = [h for h in hosts if h is not gw]
    out = [f'<svg viewBox="0 0 {size} {size}" width="{min(size, 900)}">']
    nodes = []
    for i, h in enumerate(others):
        a = 2 * math.pi * i / max(len(others), 1) - math.pi / 2
        x, y = c + r * math.cos(a), c + r * math.sin(a)
        out.append(f'<line x1="{c}" y1="{c}" x2="{x:.0f}" y2="{y:.0f}" stroke="#34455a"/>')
        nodes.append((h, x, y))
    out.append(f'<circle cx="{c}" cy="{c}" r="26" fill="{COLORS[gw["grade"]] if gw else "#5d6d7e"}"/>'
               f'<text x="{c}" y="{c + 42}">{e(gw["ip"]) if gw else "network"}</text>'
               f'<text x="{c}" y="{c + 4}" style="fill:#0f1722;font-weight:700">{"GW" if gw else "LAN"}</text>')
    for h, x, y in nodes:
        label = "You" if h.get("is_self") else h["grade"]
        out.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="16" fill="{COLORS[h["grade"]]}"><title>{e(h["type"])}</title></circle>'
                   f'<text x="{x:.0f}" y="{y + 4:.0f}" style="fill:#0f1722;font-weight:700">{label}</text>'
                   f'<text x="{x:.0f}" y="{y + 30:.0f}">{e(h["ip"])}</text>'
                   f'<text x="{x:.0f}" y="{y + 44:.0f}" style="fill:#8a99ab">{e((h.get("hostname") or "")[:24])}</text>')
    return "".join(out) + "</svg>"


CATEGORY_LABELS = dict(CATEGORIES, **{"vulnerable-software": "Known vulnerable software"})


def cve_table(cves):
    if not cves:
        return ""
    rows = []
    for c in cves:
        link = (f'<a href="https://nvd.nist.gov/vuln/detail/{e(c["cve"])}" target="_blank" rel="noopener">{e(c["cve"])}</a>'
                if c.get("cve") else "end-of-life")
        badge = '<span class="tag kev">ACTIVELY EXPLOITED</span>' if c.get("kev") else ""
        badge += '<span class="tag kev">RANSOMWARE</span>' if c.get("ransomware") else ""
        rows.append(f'<tr><td>{link}</td><td>{c["cvss"] if c.get("cvss") is not None else "-"}</td>'
                    f'<td>{c.get("year") or ""}</td><td>{badge}{e(c.get("title") or "")}</td></tr>')
    label = f"{len(cves)} CVE(s) involved" if any(c.get("cve") for c in cves) else "details"
    return (f'<details{" open" if len(cves) <= 3 else ""}><summary>{label}</summary><table class="cves">'
            f'<tr><th>CVE</th><th>CVSS</th><th>Year</th><th>What it is</th></tr>{"".join(rows)}</table></details>')


def finding_html(f):
    color = SEV_COLORS[f["severity"]]
    tags = ""
    if any(c.get("kev") for c in f["cves"]):
        tags += '<span class="tag kev">ACTIVELY EXPLOITED</span>'
    if f.get("category"):
        tags += f'<span class="tag">{e(CATEGORY_LABELS.get(f["category"], f["category"]))}</span>'
    tags += f'<span class="tag" title="how sure NetScan is">{e(f.get("confidence", "confirmed"))}</span>'
    return (f'<div class="f" style="border-color:{color}"><span class="sev" style="background:{color}">{f["severity"]}</span>'
            f'<b>{e(f["title"])}</b>{" (port %d)" % f["port"] if f["port"] else ""}<div style="margin:3px 0">{tags}</div>'
            f'<span class="muted">What it means:</span> {e(f["why"])}<br><span class="muted">What to do:</span> {e(f["fix"])}'
            f'{cve_table(f["cves"])}</div>')


def host_html(h):
    rows = "".join(f"<tr><td>{p['port']}</td><td>{e(p['service'])}</td><td>{e(p['banner'])}</td>"
                   f"<td>{e(', '.join((x['name'] + ' ' + x['version']).strip() for x in p.get('products', [])))}</td></tr>"
                   for p in h["ports"]) or '<tr><td colspan="4" class="muted">no open ports found</td></tr>'
    finds = "".join(map(finding_html, h["findings"])) or '<div class="muted">No issues detected.</div>'
    meta = " &middot; ".join(e(x) for x in (h["hostname"], h["mac"], h["vendor"], "found by " + h["found_by"]) if x)
    return (f'<div class="host"><span class="grade" style="background:{COLORS[h["grade"]]}">{h["grade"]}</span>'
            f'<b style="font-size:18px">{e(h["ip"])}</b> &mdash; {e(h["type"])}<div class="muted">{meta} &middot; risk score {h["score"]}/100</div>'
            f'<table><tr><th>Port</th><th>Service</th><th>Banner / details</th><th>Software detected</th></tr>{rows}</table>{finds}</div>')


def summary_html(hosts):
    """A short, non-technical overview with the five most urgent fixes."""
    order = SEVERITIES
    allf = [(h, f) for h in hosts for f in h["findings"] if f["severity"] != "info"]
    if not hosts:
        return '<p>No devices answered. The network may block device-to-device traffic ("client isolation").</p>'
    allf.sort(key=lambda x: (order.index(x[1]["severity"]), not any(c.get("kev") for c in x[1]["cves"]),
                             x[1].get("confidence") != "confirmed"))
    bad = [h for h in hosts if h["grade"] in "DF"]
    kev = sum(1 for _, f in allf if any(c.get("kev") for c in f["cves"]))
    text = (f"<p>NetScan found <b>{len(hosts)}</b> device(s). <b>{len(bad)}</b> of them {'has' if len(bad) == 1 else 'have'} serious problems (grade D or F)"
            + (f", and <b>{kev}</b> finding(s) involve vulnerabilities that attackers are actively exploiting today" if kev else "")
            + ".</p>")
    if not allf:
        return text + "<p>Nothing risky was found. Keep devices updated and scan again from time to time.</p>"
    items = "".join(
        f'<li><span class="sev" style="background:{SEV_COLORS[f["severity"]]}">{f["severity"]}</span>'
        f'<b>{e(h["ip"])}</b> ({e(h["type"])}){" port %d" % f["port"] if f["port"] else ""}: {e(f["title"])}'
        f'<br><span class="muted">Do this:</span> {e(f["fix"])}</li>' for h, f in allf[:5])
    return text + f'<div class="todo"><p><b>Fix these first:</b></p><ol>{items}</ol></div>'



def summary(hosts):
    counts = {s: 0 for s in SEVERITIES}
    for h in hosts:
        for f in h["findings"]:
            counts[f["severity"]] += 1
    return counts


def analyst_html(insights, ai_text):
    out = "".join(f'<div class="f" style="border-color:{SEV_COLORS[i["severity"]]}"><span class="sev" style="background:'
                  f'{SEV_COLORS[i["severity"]]}">{i["severity"]}</span><b>{e(i["title"])}</b><br>{e(i["detail"])}</div>'
                  for i in insights)
    if ai_text:
        out += f'<h3>AI assistant assessment</h3><div class="host" style="white-space:pre-wrap">{e(ai_text)}</div>'
    return out


def changes_html(changed):
    if changed is None:
        return ""
    return "<h2>What changed since the earlier scan</h2>" + (analyst_html(changed, "") or "<p>Nothing changed.</p>")


def write_html(path, meta, hosts, insights=(), ai_text="", changed=None):
    counts = summary(hosts)
    cards = f'<div class="card"><b>{len(hosts)}</b>devices</div>' + \
            f'<div class="card"><b>{sum(len(h["ports"]) for h in hosts)}</b>open ports</div>' + \
            "".join(f'<div class="card"><b style="color:{SEV_COLORS[s]}">{counts[s]}</b>{s}</div>' for s in SEVERITIES) + \
            f'<div class="card"><b style="color:#ff6b6b">{sum(1 for h in hosts for f in h["findings"] if any(c.get("kev") for c in f["cves"]))}</b>actively exploited</div>'
    ranked = sorted(hosts, key=lambda h: -h["score"])
    html = (PAGE.replace("__TARGET__", e(meta["target"])).replace("__DATE__", e(meta["date"]))
            .replace("__SECS__", str(meta["seconds"])).replace("__CARDS__", cards)
            .replace("__LIBRARY__", e(meta.get("library", ""))).replace("__SUMMARY__", summary_html(hosts))
            .replace("__CHANGES__", changes_html(changed)).replace("__AI__", analyst_html(insights, ai_text))
            .replace("__MAP__", topology_svg(hosts)).replace("__HOSTS__", "".join(map(host_html, ranked))))
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)


def write_json(path, meta, hosts, insights=(), ai_text="", changed=None):
    slim = []
    for h in hosts:
        d = dict(h)
        d["ports"] = [{k: v for k, v in p.items() if k != "http"} for p in h["ports"]]
        slim.append(d)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "summary": summary(hosts), "insights": list(insights),
                   "ai_assessment": ai_text, "changes": changed, "hosts": slim}, f, indent=2)
