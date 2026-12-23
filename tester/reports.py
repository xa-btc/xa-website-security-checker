import csv
import html
import io
import json
import unicodedata

from .review import certificate_inventory, review_guides
from .rules import REVIEW_STATUSES, summarize_findings


def _quantity(number, singular, plural=None):
    return f"{number} {singular if number == 1 else plural or singular + 's'}"


def _csv_cell(value):
    """Keep spreadsheet formula prefixes inert without normalizing the exported text."""
    text = str(value)
    for char in text:
        if char in "\t\n\r" or unicodedata.normalize("NFKC", char) in ("=", "+", "-", "@"):
            return "'" + text
        if not char.isspace() and unicodedata.category(char) not in ("Cc", "Cf"):
            break
    return text


_STATES = {"completed": "Completed", "partial": "Partial", "running": "In progress", "queued": "Queued",
           "cancelled": "Cancelled", "failed": "Failed", "interrupted": "Interrupted"}
_SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def count_summary(result):
    """Build the aggregate report from a fixed vocabulary. Never copy user-supplied labels."""
    findings = result.get("findings", [])
    pages = result.get("pages", [])
    status = result.get("status")
    pending = result.get("queued_unvisited")
    reasons = result.get("skip_counts")

    def counts(field, labels):
        rows = dict.fromkeys(labels, 0)
        for item in findings:
            key = item.get(field)
            if not isinstance(key, str) or key not in labels:
                key = "other"
            rows[key] = rows.get(key, 0) + 1
        return rows

    return {
        "status": status if isinstance(status, str) and status in _STATES else "unknown",
        "pages": len(pages),
        "errors": len(result.get("errors", [])),
        "truncated_pages": sum(bool(page.get("truncated")) for page in pages),
        "skip_decisions": sum(n for n in reasons.values() if type(n) is int and n > 0) if isinstance(reasons, dict) else None,
        "skip_examples": len(result.get("skipped", [])),
        "queued_unvisited": pending if type(pending) is int and pending >= 0 else None,
        "occurrences": len(findings),
        "severity": counts("severity", _SEVERITY),
        "review_status": counts("status", REVIEW_STATUSES),
    }


def summary_report(result):
    summary = count_summary(result)
    state = _STATES.get(summary["status"], "Unknown")
    pages, errors, truncated = summary["pages"], summary["errors"], summary["truncated_pages"]
    if summary["skip_decisions"] is not None:
        coverage = _quantity(summary["skip_decisions"], "recorded skip decision")
    else:
        coverage = _quantity(summary["skip_examples"], "retained skip example") + " (total unavailable)"
    if summary["queued_unvisited"] is not None:
        coverage += " · " + _quantity(summary["queued_unvisited"], "distinct URL") + " left in the queue"
    warning = ""
    if state != "Completed" or errors or truncated or not pages:
        warning = '<p class="warning">Coverage is incomplete. Review the local scan before drawing conclusions.</p>'

    def rows(field, labels):
        return "".join(f'<tr><th scope="row">{labels.get(key, "Other / unrecorded")}</th><td>{n}</td></tr>'
                       for key, n in summary[field].items())

    severity = rows("severity", _SEVERITY)
    status = rows("review_status", REVIEW_STATUSES)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Scan summary | XA Website Security Checker</title>
<style>
body{{max-width:46rem;margin:3rem auto;padding:0 1rem;color:#203c33;font:1rem/1.55 system-ui,sans-serif}}
h1,caption{{font-weight:650;letter-spacing:-.02em}}h1{{margin:0}}p{{margin:.6rem 0}}
table{{width:100%;border-collapse:collapse;margin:1.4rem 0;break-inside:avoid}}
caption{{text-align:left;font-size:1.25rem}}th,td{{padding:.35rem 0;border-bottom:1px solid #dbe6df}}
th{{text-align:left;font-weight:400}}td{{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}}
.warning{{border-left:4px solid #ad6400;padding-left:1rem}}footer{{font-size:.9rem;color:#486056}}
</style></head><body><main>
<header>XA Website Security Checker · Counts only</header><h1>Scan summary</h1>
<p><strong>{state}</strong> · {_quantity(pages, "page")} recorded · {_quantity(errors, "error")} · {_quantity(truncated, "truncated page")}</p>
<p>{coverage}</p>
{warning}<p><strong>{_quantity(summary["occurrences"], "recorded occurrence")}</strong> across all review statuses. Each table counts the same occurrences once.</p>
<table><caption>Severity</caption><tbody>{severity}</tbody></table>
<table><caption>Review status</caption><tbody>{status}</tbody></table>
<footer>This summary omits website identifiers, evidence, notes and configuration. Counts can still be sensitive. They describe a single scan and do not establish security or compliance.</footer>
</main></body></html>""".encode()


def export_report(scan, project, kind):
    r = scan["result"]
    if r.get("unreadable"):
        raise ValueError("This saved scan is unreadable. A report cannot be generated.")
    if kind == "summary":
        return summary_report(r), "text/html; charset=utf-8"
    if kind == "json":
        return json.dumps({"website": project["name"], "target": project["url"], "scan": scan}, indent=2).encode(), "application/json"
    if kind == "csv":
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        columns = ["severity", "title", "url", "confidence", "status", "evidence", "remediation", "note"]
        writer.writerow(columns)
        for f in r["findings"]:
            # Prevent spreadsheet formula execution when an untrusted string is opened.
            writer.writerow([_csv_cell(f.get(column, "")) for column in columns])
        return out.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8"
    if kind != "html":
        raise ValueError("Report format must be summary, json, html or csv.")
    def e(value):
        return html.escape(str(value))

    def finding_card(f, number):
        reference = " · ".join(str(f[key]) for key in ("rule", "cwe") if f.get(key))
        status = REVIEW_STATUSES.get(f.get("status", "open"), "Unrecorded")
        note = f'<h4>Review note</h4><p class="note">{e(f["note"])}</p>' if f.get("note") else ""
        return f"""<article id="occurrence-{number}">
<span class="badge">{e(f["severity"].upper())} · {e(f["confidence"])} confidence · {e(status)}</span>
<h3>{number}. {e(f["title"])}</h3><p class="url">{e(f["url"])}</p>
<h4>Evidence</h4><pre>{e(f["evidence"])}</pre>
<h4>Recommended fix</h4><p>{e(f["remediation"])}</p>{note}
<footer>{e(reference)} <a href="#issues">Back to issue types</a></footer>
</article>"""

    items = "".join(finding_card(f, i) for i, f in enumerate(r["findings"], 1))
    limits = "".join(f"<li>{e(x)}</li>" for x in r["limitations"])
    errors = "".join(f'<li>{e(x["url"])}: {e(x["message"])}</li>' for x in r["errors"])
    skipped = "".join(f'<li>{e(x["url"])}: {e(x["reason"])}</li>' for x in r["skipped"])
    pages = [(p["status"], p["url"], f'{p["elapsed_ms"]} ms', "Yes" if p["truncated"] else "No") for p in r["pages"]]
    crypto = []
    for page in r["pages"]:
        transport = page.get("tls") or {}
        if transport.get("protocol"):
            crypto.append((page["url"], transport["protocol"], transport.get("cipher", ""),
                           transport.get("key_exchange", "Unrecorded"),
                           transport.get("certificate_public_key", transport.get("certificate_inventory_status", "Unrecorded")),
                           transport.get("certificate_signature_oid", "Unrecorded"), transport.get("certificate_sha256", "Unrecorded"),
                           "Verified" if transport.get("verified") else "Unverified"))
    groups = summarize_findings(r["findings"])

    def table(headers, rows):
        if not rows:
            return '<p class="muted">No records.</p>'
        heading = "".join(f'<th scope="col">{e(h)}</th>' for h in headers)
        body = "".join("<tr>" + "".join(f'<td data-label="{e(h)}">{e(v)}</td>' for h, v in zip(headers, row)) + "</tr>" for row in rows)
        return f'<div class="scroll" tabindex="0" role="region" aria-label="{e(headers[0])} table"><table><thead><tr>{heading}</tr></thead><tbody>{body}</tbody></table></div>'

    coverage = '<h2>Issue types</h2>' + table(['Issue', 'Severity', 'Occurrences', 'Locations', 'Open / reviewing', 'Accepted risk', 'False positive'], [(g['title'], g['severity'], g['occurrences'], len(g['urls']), g['open_occurrences'], g['accepted_occurrences'], g['false_positive_occurrences']) for g in groups])
    guides = review_guides(r["findings"])
    if guides:
        coverage += '<h2>How to verify the fixes</h2><p>Manual follow-up for each issue type. These steps have not been performed by the scanner.</p>'
        coverage += table(["Issue", "Context", "Verification"],
                          [(g["title"], guides[g["rule"]]["context"], guides[g["rule"]]["verify"])
                           for g in groups if g["rule"] in guides])
    comparison = r.get("comparison", {})
    if comparison.get("baseline_created_at"):
        coverage += '<h2>Scan comparison</h2><p>Baseline ' + e(comparison["baseline_created_at"]) + ' · New occurrences ' + e(comparison["new"]) + '</p>'
        counts = comparison.get("coverage")
        if counts is not None:
            coverage += '<p>Previous occurrences not seen in this scan, grouped by available evidence. Absence does not prove a fix.</p>'
            coverage += table(["Same check on comparable page", "Page absent", "Without comparable evidence"],
                              [(counts["same_check"], counts["page_missing"], counts["uncertain"])])
    overview = coverage
    coverage = ""
    if r.get("skip_counts"):
        coverage += '<h2>Recorded skip decisions</h2><p>Repeated links can count more than once. At most 100 URL examples are retained.</p>'
        coverage += table(["Reason", "Count"], sorted(r["skip_counts"].items(), key=lambda item: -item[1]))
    if r.get("queued_unvisited"):
        coverage += '<p>Distinct unvisited URLs remaining in the queue at this snapshot: ' + e(r["queued_unvisited"]) + '</p>'
    coverage += '<h2>Observed hostnames</h2><p>Inventory leads only; other hosts are not automatically scanned.</p>' + table(['Host', 'Source', 'Scope'], [(a['host'], a['source'], a['scope']) for a in r.get('assets', [])])
    coverage += '<h2>HTTPS cryptographic inventory</h2><p>Each row describes one observed connection. Confirm other supported groups and certificate migration plans with your TLS provider.</p>'
    coverage += table(['Page', 'TLS', 'Cipher', 'Key exchange', 'Leaf public key', 'Issuer signature OID', 'Leaf certificate SHA-256', 'Certificate trust'], crypto) if crypto else '<p>No HTTPS page recorded.</p>'
    leaves = r.get("certificates")
    if leaves is None:
        leaves = certificate_inventory(r)
    if leaves:
        coverage += '<h3>Leaf certificates</h3><p>Trust and expiry describe the scan date. Newly observed fingerprints can reflect renewal or different CDN nodes. Only verified samples for the same host and port are compared.</p>'
        coverage += table(["Endpoint", "Pages", "Trust", "Issuer", "Expires", "SHA-256", "Baseline"],
                          [(leaf["endpoint"], leaf["pages"], "Verified" if leaf["verified"] else "Unverified",
                            leaf["issuer"], leaf["expires"], leaf["fingerprint"] or "Unrecorded", leaf["comparison"]) for leaf in leaves])
    network = r.get('network')
    tls = r.get('tls_checks')
    coverage += '<h2>Selected-host TCP observations</h2><p>' + e(network['note'] if network else 'Not evaluated for this scan.') + '</p>'
    if network:
        coverage += table(['Address', 'Port', 'State', 'Service hint', 'Reason'], [(x['address'], x['port'], x['state'], x['service_hint'], x.get('reason', '')) for x in network['observations']])
    if r.get('comparison', {}).get('new_open_ports'):
        coverage += '<p>Newly observed open ports: ' + e(', '.join(r['comparison']['new_open_ports'])) + '</p>'
    coverage += '<h2>TLS protocol capabilities</h2><p>' + e(tls['note'] if tls else 'Not evaluated for this scan.') + '</p>'
    if tls:
        coverage += table(['Protocol', 'State', 'Negotiated', 'Cipher', 'Reason'], [(x['protocol'], x['state'], x.get('negotiated', ''), x.get('cipher', ''), x.get('reason', '')) for x in tls['observations']])
    coverage += '<h2>Exposure probe outcomes</h2>' + table(['URL', 'HTTP', 'Outcome'], [(x['url'], x.get('http_status', ''), x['outcome']) for x in r.get('probes', [])])
    coverage += '<h2>Discovery documents</h2>' + table(['URL', 'Type', 'HTTP', 'Entries', 'Note'], [(x['url'], x['type'], x['status'], x.get('discovered', 0), x.get('note', '') + (' Entry limit reached.' if x.get('limited') else '')) for x in r.get('discovery', [])])
    open_count = sum(group["open_occurrences"] for group in groups)
    status_notice = ""
    if r["status"] != "completed" or r["errors"] or not pages:
        status_notice = '<p class="warning">Coverage is incomplete. Review the errors and scan scope before interpreting these results.</p>'
    elif r.get("queued_unvisited") or r.get("skipped"):
        status_notice = '<p class="warning">Some URLs were skipped or left in the queue. Check the scope and coverage below.</p>'

    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>XA Website Security Checker | Assessment report</title><style>{_REPORT_CSS}</style></head>
<body id="top"><main>
<header><div class="brand">XA Website Security Checker · Local report</div>
<h1>{e(project["name"])}</h1><p class="url">{e(project["url"])}</p>
<p>{e(scan["created_at"])} · {e(r["status"])} · {e(_quantity(r["requests"], "request"))}</p>
<div class="totals">
<div><b>{open_count}</b> Open or reviewing</div>
<div><b>{len(r["findings"])}</b> All occurrences</div>
<div><b>{len(pages)}</b> {"Page" if len(pages) == 1 else "Pages"} observed</div>
<div><b>{len(r["errors"])}</b> Errors</div>
</div></header>
{status_notice}
<nav aria-label="Report sections">
<a href="#issues">Issue types</a><a href="#findings">Findings</a><a href="#scope">Scope</a>
<a href="#pages">Pages</a><a href="#errors">Errors and skips</a><a href="#inventory">Inventory</a>
</nav>
<p class="muted">This full report can contain private paths and review notes. Use the counts-only download for a summary without site details.</p>
<section id="issues">{overview}</section>
<section id="findings"><h2>Individual findings</h2>
{items or '<p>No findings recorded. Review coverage and errors before drawing conclusions.</p>'}</section>
<section id="scope"><h2>Scope and limitations</h2><ul>{limits}</ul>
<p>{e(comparison.get("note", ""))}</p>
<h3>Scan settings</h3>{table(["Setting", "Value"], [(key.replace("_", " ").capitalize(), value) for key, value in r["options"].items()])}
<h3>Checks evaluated</h3><p>{e(", ".join(r["checked_rules"])) or "None recorded."}</p></section>
<section id="pages"><h2>Pages observed</h2>{table(["Status", "URL", "Time", "Truncated"], pages)}</section>
<section id="errors"><h2>Errors and incomplete checks</h2><ul>{errors or '<li>None recorded.</li>'}</ul>
<h2>Skipped URLs (up to 100 examples)</h2><ul>{skipped or '<li>None recorded.</li>'}</ul></section>
<section id="inventory">{coverage}</section>
<footer>XA Website Security Checker <a href="#top">Back to top</a></footer>
</main></body></html>"""
    return document.encode(), "text/html; charset=utf-8"


_REPORT_CSS = """
*{box-sizing:border-box}
body{margin:0;background:#f4f7f6;font:16px/1.55 system-ui,sans-serif;color:#213a37;overflow-wrap:anywhere}
main{max-width:1120px;margin:0 auto;padding:36px 24px 72px}
header{background:#103937;color:white;padding:28px;border-radius:16px}
.brand{font-size:.85rem;color:#afe4d7;font-weight:600;letter-spacing:.03em}
h1,h2,h3,h4{line-height:1.3;break-after:avoid}
h1{font-size:clamp(1.6rem,4vw,2.5rem);margin:.5rem 0}
h2{font-size:1.4rem;margin-top:2rem}h3{font-size:1.12rem}h4{margin:1rem 0 .25rem}
p{margin:.5rem 0}li{margin-bottom:.4rem}ul{padding-left:1.4rem}
.totals{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;border-top:1px solid #446864;margin-top:20px;padding-top:16px;font-size:.9rem}
.totals b{display:block;font-size:1.65rem}
nav,footer{display:flex;flex-wrap:wrap;gap:8px 20px;font-size:.92rem;margin:1.5rem 0}
footer{justify-content:space-between;margin-bottom:0;color:#46645f}
a{color:#006358;font-weight:600;text-underline-offset:3px}
:target{scroll-margin-top:1.5rem}
.warning{background:#fff2d8;color:#6f4208;border-left:4px solid #bc7212;padding:12px;margin:18px 0}
.muted,.badge{font-size:.9rem;color:#48615d}
article,.scroll{border:1px solid #d1dfdc;background:white;border-radius:12px;margin:1rem 0}
article{padding:22px;break-inside:avoid}
pre,.note,td{white-space:pre-wrap}pre{font-size:.9rem;background:#f1f6f4;padding:12px;border-radius:7px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.89rem}
td,th{text-align:left;border-bottom:1px solid #dbe4e1;padding:10px;vertical-align:top}
th{background:#e3efeb;overflow-wrap:normal}tr:last-child td{border-bottom:0}
td{min-width:7rem;max-width:34rem}td:first-child{min-width:10rem}
@media(max-width:650px){main{padding:16px}header,article{padding:16px}.totals{grid-template-columns:1fr 1fr}}
@media screen and (max-width:700px){
.scroll{overflow:visible}table,tbody{display:block}thead{position:absolute;clip-path:inset(50%);height:1px;width:1px;overflow:hidden}
tr{display:block;padding:12px;border-bottom:1px solid #d1dfdc}tr:last-child{border:0}
td,td:first-child{display:grid;grid-template-columns:minmax(0,34%) minmax(0,1fr);gap:8px;min-width:0;max-width:none;border:0;padding:5px 0}
td::before{content:attr(data-label);font-weight:600;color:#46645f}
}
@media print{
@page{margin:14mm}
body{background:white;font-size:10pt}main{padding:0}header,.brand{background:white;color:#103937}
header{border:1px solid #d1dfdc}nav,footer a{display:none}
.scroll{overflow:visible;border-radius:0}table{table-layout:fixed;font-size:8pt}
td,th,td:first-child{min-width:0;padding:4px;overflow-wrap:anywhere}tr{break-inside:avoid}
}
"""
