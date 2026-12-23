# XA Website Security Checker

Review the security headers, cookies, forms, and TLS configuration of a website you manage. The local dashboard groups repeated findings, shows the evidence behind each one, and compares results across scans. Requires Python 3.10 or newer and uses only the standard library.

## Quick start

1. On Windows, double-click **Start XA Website Security Checker.cmd**. You can also run `python start.py` from the project folder.
2. Open **http://127.0.0.1:8765/** and choose **Try a local demo** to explore the workflow with a synthetic website on your computer.
3. To check your own site, choose **Add website**, enter its final URL, and open **Website settings** to set the allowed paths and exclusions. Choose **New scan** to begin. Keep the console open while using the dashboard and press **Ctrl+C** there to stop it.

For a temporary dashboard, run `python -B start.py --memory-only`. It starts with an empty in-memory database and leaves saved projects alone. Closing the browser tab does not stop the server. Press **Ctrl+C** in its console to discard that session. Downloads, browser history and operating system artifacts can remain. Use a different `--port` if your usual dashboard is already running.

## Example scan

These screenshots use invented records for `storefront.example`. The overview shows six occurrences across four pages. Two occurrences are new since the previous comparable scan.

![Demo overview showing page coverage, new occurrences, and findings by severity](screenshots/demo-overview.png)

**Findings** groups repeated issues so you can see which fix affects the most pages. In this example, one missing Content Security Policy accounts for four occurrences.

![Grouped demo findings with severity, occurrence counts, and report export controls](screenshots/demo-findings.png)

Open an occurrence to see the **observed evidence** and **recommended fix**. Expand **How to verify the fix** for manual checks. Review status and notes follow that occurrence across scans of the same website. Use **Accepted risk** for a real issue you are keeping and **False positive** when the evidence does not support the finding. Both stay in the report and leave the open list. Filter by status to revisit a decision or reopen it.

![Demo Content Security Policy finding with observed evidence, remediation, and a review note](screenshots/demo-evidence.png)

## Manual review

Open **Manual review** for a website to record checks that need evidence beyond page responses. The ten items cover administrator access, session lifecycle, authorization, secrets, releases, certificate renewal, data retention, logging, backup restoration and incident response. Each item includes a question and suggested evidence. You can use this view before running a scan.

Choose **Needs work**, **Reviewed**, **Not applicable**, or **Unreviewed** and save a short reference or next action. Notes are local to that website and excluded from all scan reports. Avoid personal details and credentials. If another window saves the same item first, copy your draft and refresh the checklist before trying again. Manual decisions do not change findings or certify compliance.

## Coverage and reports

| Feature | What it covers |
| --- | --- |
| Default scan | Checks same-origin HTTP responses and HTML for header, cookie, form, content, and transport issues. Defaults to 30 pages, depth 3, and two requests per second. |
| Optional checks | Enhanced mode raises the page limit to 200 and enables sitemap discovery and exposure checks. TCP reachability and TLS protocol checks are separate options for infrastructure you have permission to test. |
| Review and export | **Coverage & checks** lists observed pages, evaluated rules, and errors. **Scan history** compares compatible runs and separates missing occurrences by whether a comparable page and rule were checked again. A missing occurrence does not prove a fix. Export HTML or JSON for full scan context, CSV for findings, or **Counts only** for a summary without site details. |

A completed scan can still leave URLs in the queue. **Coverage & checks** shows distinct unvisited URLs, recorded skip decisions and up to 100 skipped examples. A repeated link can generate multiple skip decisions. Older results may have examples without totals. **Scan history** compares the last completed run with matching options, detector revision and presence of authentication. Different accounts can still expose different pages.

In **Findings**, **Counts only** downloads a standalone HTML summary of scan status, coverage counts, severity and review status. It omits names, URLs, dates, evidence, notes, configuration and identifiers. Review the counts before sharing. Every export covers the selected scan regardless of active filters.

The default HTTPS crawl records the negotiated protocol, cipher, TLS 1.3 key exchange when observable, and leaf certificate SHA-256 fingerprint. Open **Coverage & checks** to expand a leaf certificate and review its issuer, expiry and fingerprint. Verified fingerprints are compared with the previous matching completed scan at the same host and port. A newly observed fingerprint may reflect renewal or another CDN node. Trust is recorded at scan time. A classical group describes the connection made by this client. Check your CDN or TLS terminator configuration for hybrid ML-KEM support, and review certificate migration separately with your issuer. With the optional Python package `cryptography` installed, the checker also records the leaf public key algorithm and the issuer signature algorithm identifier (OID) in JSON and HTML reports. Older reports retain their original observations. An unobserved or unclassified group leaves readiness undetermined. [CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

Scan only sites you own or have permission to assess. Exclude routes where a GET request can change data. The scanner reads responses and HTML. JavaScript interactions and signed-in workflows that require a browser need separate review.

## Local data and CLI

By default, the dashboard listens on loopback and stores history and manual reviews in `data/website-tester.sqlite3`. Optional authentication headers stay in memory for the scan and require verified HTTPS. New scans mask bare query segments, recognized credentials, cookie values and common URL-encoded forms of longer secrets in progress updates and reports, including error messages, grouped URLs, and discovered hostnames. Redaction is best effort. Short or encoded values can remain visible. Review paths, titles, and notes before sharing an export. Earlier reports do not receive the new redaction rules retroactively.

To back up history, stop the app and copy the entire `data/` folder. The dashboard adds a separate checklist table on startup. If a scan is marked unreadable, its saved JSON remains untouched and exports for that record are disabled. Work from a copy when investigating a damaged record. Git excludes local scan data and exports by default.

For a one-off scan, run the first command below with your own URL. It prints JSON and keeps dashboard history separate. The second form prints aggregate JSON for logs without the target, URLs, evidence or notes. The command itself may still be saved in shell history. Use `python start.py --help` for options or `python -B -m unittest discover -s tests` to run the test suite.

```powershell
python start.py --scan https://your-site.example/ --max-pages 10
python start.py --scan https://your-site.example/ --max-pages 10 --counts-only
```

A one-off scan returns exit code `0` when completed and `2` when the scan returns an incomplete result. A launch or processing error can return `1`. The exit code describes execution. Review the findings even when it returns `0`.

## License

Licensed under [AGPL-3.0-or-later](LICENSE).
