import csv
import http.client
import io
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import start
from tester.network import Client, NetworkError, Response, display_url
from tester.server import Application
from tester.privacy import ReportRedactor
from tester.reports import export_report
from tester.review import REVIEW_GUIDES, certificate_inventory, compare_coverage, review_guides
from tester.rules import RULES
from tester.scanner import DEFAULTS, run_scan
from tester.storage import Store


def page(fingerprint="a" * 64, url="https://example.test/", verified=True):
    return {"url": url, "tls": {"verified": verified, "certificate_sha256": fingerprint,
            "protocol": "TLSv1.3", "issuer": "<i>Test issuer</i>", "expires": "Jan  1 00:00:00 2040 GMT"}}


class ExportTests(unittest.TestCase):
    def test_command_line_counts_omit_private_fields_and_preserve_exit_code(self):
        result = {"status": "partial", "pages": [{"url": "private-fixture"}],
                  "errors": [{"message": "private-fixture"}], "skip_counts": {"private-fixture": 5},
                  "findings": [{"severity": "high", "status": "open", "evidence": "private-fixture"},
                               {"severity": "private-fixture", "status": "private-fixture"}]}
        for status, expected in [("partial", 2), ("failed", 2), ("completed", 0)]:
            result["status"] = status
            output = io.StringIO()
            with patch("sys.argv", ["start.py", "--scan", "https://private-fixture.test/", "--counts-only"]), patch.object(start, "run_scan", return_value=result), redirect_stdout(output):
                self.assertEqual(start.main(), expected)
            self.assertNotIn("private-fixture", output.getvalue())
            counts = json.loads(output.getvalue())
            self.assertEqual(counts["status"], status)
            self.assertEqual(counts["severity"]["high"], 1)
            self.assertEqual(counts["review_status"]["other"], 1)
            self.assertEqual(counts["skip_decisions"], 5)
            self.assertEqual(sum(counts["severity"].values()), counts["occurrences"])

    def test_diagnostics_exclude_sensitive_exception_context(self):
        try:
            raise RuntimeError("secret-should-not-appear")
        except RuntimeError as exc:
            report = start.crash_summary(exc)
        self.assertIn("RuntimeError", report)
        self.assertIn("test_review.py", report)
        self.assertNotIn("secret-should-not-appear", report)
        self.assertNotIn(str(Path(__file__).parent), report)

    def test_invalid_target_gets_a_generic_cli_error(self):
        errors = io.StringIO()
        with patch("sys.argv", ["start.py", "--scan", "invalid-private-target"]), redirect_stderr(errors):
            self.assertEqual(start.main(), 1)
        self.assertNotIn("invalid-private-target", errors.getvalue())
        self.assertIn("target URL", errors.getvalue())

    def test_command_line_counts_fail_closed_on_error(self):
        output = io.StringIO()
        with patch("sys.argv", ["start.py", "--scan", "https://private-fixture.test/", "--counts-only"]), patch.object(start, "run_scan", side_effect=RuntimeError("private-fixture")), redirect_stdout(output):
            self.assertEqual(start.main(), 1)
        self.assertNotIn("private-fixture", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["status"], "failed")

    def test_spreadsheet_prefixes_and_unicode_quoting(self):
        unsafe = ["=1+1", " +1", "\tlabel", "\ntext", "\rtext", "\ufeff@name", "\u200b-1", "\uff1d1+1"]
        safe = ["normal@example.test", "Note, with commas", 'quoted "detail"', "first\nsecond", "Crème"]
        rows = [{"note": value} for value in unsafe + safe]
        body, _ = export_report({"result": {"findings": rows}}, {}, "csv")
        records = list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
        self.assertEqual([r["note"] for r in records], ["'" + v for v in unsafe] + safe)


class CoverageTests(unittest.TestCase):
    def test_skip_decisions_continue_past_the_example_limit_and_queue_is_distinct(self):
        base = "https://store.example/"
        html = "".join(f'<a href="/p?token=private{i}">Link</a>' for i in range(125))
        html += '<a href="/later">1</a><a href="/later">2</a><a href="/last">3</a>'
        response = Response(base, 200, [("Content-Type", "text/html")], html, 1)
        with patch.object(Client, "get", return_value=response) as get:
            result = run_scan(base, {**DEFAULTS, "max_pages": 1})
        get.assert_called_once()
        self.assertEqual(len(result["skipped"]), 100)
        self.assertEqual(result["skip_counts"], {"Query crawling disabled.": 125})
        self.assertEqual(result["queued_unvisited"], 2)
        self.assertNotIn("private124", json.dumps(result))
        scan = {"result": result, "created_at": "today"}
        project = {"url": base, "name": "Fixture"}
        summary = export_report(scan, project, "summary")[0]
        self.assertIn(b"125 recorded skip decisions", summary)
        self.assertIn(b"2 distinct URLs", summary)
        self.assertNotIn(b"Query crawling disabled", summary)
        html = export_report(scan, project, "html")[0]
        self.assertIn(b'Query crawling disabled.</td><td data-label="Count">125', html)
        del result["skip_counts"]
        del result["queued_unvisited"]
        self.assertIn(b"100 retained skip examples", export_report(scan, project, "summary")[0])

    def test_summary_cannot_interpolate_private_coverage_fields(self):
        result = {"skip_counts": {"SENSITIVE": "SENSITIVE"}, "queued_unvisited": "SENSITIVE"}
        self.assertNotIn(b"SENSITIVE", export_report({"result": result}, {}, "summary")[0])


class HistoryRecoveryTests(unittest.TestCase):
    def test_malformed_history_is_preserved_and_skipped_as_a_baseline(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store(folder)
            project = store.save_project({"name": "Recovery", "url": "https://store.example/"})
            pid = project["id"]
            first = store.create_scan(pid, DEFAULTS, False)
            valid = store.scan(first)["result"]
            valid.update(status="completed", phase="Finished")
            store.update_scan(first, valid)
            broken = []
            for state, raw in [("completed", '{"sensitive":'), ("running", "null"), ("queued", "[]"), ("completed", "{}")]:
                ident = store.create_scan(pid, DEFAULTS, False)
                with store.connect() as db:
                    db.execute("UPDATE scans SET status=?,result=? WHERE id=?", (state, raw, ident))
                broken.append((ident, raw))
            store = Store(folder)
            current = store.create_scan(pid, DEFAULTS, False)
            store.update_scan(current, valid)
            self.assertEqual(store.scan(current)["result"]["comparison"]["baseline_id"], first)
            rows = store.scans(pid)
            self.assertEqual(len(rows), 6)
            self.assertEqual(sum(row["unreadable"] for row in rows), 4)
            for ident, raw in broken:
                scan = store.scan(ident)
                self.assertEqual(scan["status"], "failed")
                self.assertTrue(scan["result"]["unreadable"])
                self.assertNotIn("sensitive", json.dumps(scan))
                for kind in ("csv", "html", "json", "summary"):
                    with self.assertRaisesRegex(ValueError, "unreadable"):
                        export_report(scan, project, kind)
                with store.connect() as db:
                    self.assertEqual(db.execute("SELECT result FROM scans WHERE id=?", (ident,)).fetchone()[0], raw)

    def test_legacy_layout_adds_only_separate_manual_reviews(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store(folder)
            p = store.save_project({"name": "Legacy", "url": "https://store.example/"})
            ident = store.create_scan(p["id"], DEFAULTS, False)
            result = store.scan(ident)["result"]
            result.update(status="completed", phase="Finished")
            result.pop("detector_revision")
            result.pop("errors")
            store.update_scan(ident, result)
            store.set_triage(p["id"], "legacy", "reviewing", "Saved review")
            with store.connect() as db:
                db.execute("DROP TABLE manual_reviews")
                before = {name: [tuple(r) for r in db.execute(f"SELECT * FROM {name}")] for name in ("projects", "scans", "triage")}
            reopened = Store(folder)
            self.assertEqual(len(reopened.checklist(p["id"])["controls"]), 10)
            self.assertEqual(reopened.scan(ident)["status"], "completed")
            self.assertEqual(reopened.scan(ident)["result"]["errors"], [])
            with reopened.connect() as db:
                for name, data in before.items():
                    self.assertEqual([tuple(r) for r in db.execute(f"SELECT * FROM {name}")], data)
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")


class HistoryListTests(unittest.TestCase):
    def test_cached_totals_are_isolated_and_refresh_when_the_scan_changes(self):
        store = Store(None, memory_only=True)
        self.addCleanup(store.close)
        p = store.save_project({"name": "Example", "url": "https://store.example/"})
        ident = store.create_scan(p["id"], DEFAULTS, False)
        row = store.scan(ident)["result"]
        self.assertEqual(store.scans(p["id"])[0]["status"], "queued")
        row.update(status="running", requests=1)
        store.update_scan(ident, row)
        self.assertEqual(store.scans(p["id"])[0]["requests"], 1)
        row.update(status="completed", requests=2, pages=[{"title": "Private"}])
        store.update_scan(ident, row)
        first = store.scans(p["id"])
        first[0]["requests"] = -1
        with patch.object(store, "_read_result", side_effect=AssertionError("Decoded a completed report twice")):
            self.assertEqual(store.scans(p["id"])[0]["requests"], 2)
        self.assertNotIn("Private", repr(store._summaries))
        row.update(requests=4)
        store.update_scan(ident, row)
        self.assertEqual(store.scans(p["id"])[0]["requests"], 4)


class FailureTests(unittest.TestCase):
    def setUp(self):
        self.app = Application(None, memory_only=True)
        self.addCleanup(self.app.shutdown)
        self.store = self.app.store
        self.project = self.store.save_project({"name": "Site", "url": "https://store.example/"})
        self.pid = self.project["id"]

    def test_submit_failure_releases_queue_and_records_safe_error(self):
        with patch.object(self.app.executor, "submit", side_effect=RuntimeError("private-fixture")):
            with self.assertRaisesRegex(ValueError, "Unable to queue"):
                self.app.start_scan(self.pid, {"Cookie": "sid=private-fixture"})
        self.assertEqual(self.app.jobs, {})
        row = self.store.scans(self.pid)[0]
        self.assertEqual(row["status"], "failed")
        self.assertNotIn("private-fixture", json.dumps(self.store.scan(row["id"])))

    def test_worker_failure_retains_last_observations_and_releases_auth(self):
        headers = []

        def fail(url, options, cancel, update, auth, **kwargs):
            headers.append(auth)
            ident = next(iter(self.app.jobs))
            result = self.store.scan(ident)["result"]
            result.update(status="running", requests=3)
            update(result)
            raise OSError("private-fixture")

        with patch("tester.server.run_scan", side_effect=fail):
            ident = self.app.start_scan(self.pid, {"Authorization": "Bearer private-fixture"})
            self.app.executor.submit(lambda: None).result(timeout=5)
        self.assertEqual(headers, [{}])
        self.assertFalse(self.app.jobs)
        scan = self.store.scan(ident)
        self.assertEqual(scan["status"], "failed")
        self.assertEqual(scan["result"]["requests"], 3)
        self.assertNotIn("private-fixture", json.dumps(scan))

    def test_read_only_failure_is_consistent_and_does_not_replace_completed_data(self):
        ident = self.store.create_scan(self.pid, DEFAULTS, False)
        with patch.object(self.store, "connect", side_effect=sqlite3.OperationalError("private-fixture")):
            self.store.fail_scan(ident)
        scan = self.store.scan(ident)
        self.assertEqual(self.store.scans(self.pid)[0]["status"], "failed")
        self.assertEqual(scan["status"], "failed")
        self.assertEqual(scan["result"]["status"], "failed")
        self.assertIn("could not be saved", scan["result"]["errors"][-1]["message"])
        self.assertNotIn("private-fixture", json.dumps(scan))
        complete = self.store.create_scan(self.pid, DEFAULTS, False)
        result = self.store.scan(complete)["result"]
        result.update(status="completed", phase="Finished")
        self.store.update_scan(complete, result)
        self.store.fail_scan(complete)
        self.assertEqual(self.store.scan(complete)["status"], "completed")


class PrivacyTests(unittest.TestCase):
    def test_cache_refreshes_when_a_later_cookie_becomes_known(self):
        redactor = ReportRedactor({})
        sample = {"title": "fixture-session", "status": "fixture-session", "id": "fixture-session",
                  "urls": ["https://test.invalid/fixture-session"], "reason": "Reason fixture-session"}
        self.assertEqual(redactor.snapshot(sample), sample)
        redactor.remember_cookies(Response("https://test.invalid/", 200, [
            ("Set-Cookie", "sid=fixture-session; Secure; SameSite=None; Partitioned")], "", 1))
        masked = redactor.snapshot(sample)
        self.assertEqual(masked["title"], "[redacted]")
        self.assertEqual(masked["reason"], "Reason [redacted]")
        self.assertEqual(masked["urls"], ["https://test.invalid/[redacted]"])
        self.assertEqual(masked["status"], sample["status"])
        self.assertEqual(masked["id"], sample["id"])
        self.assertEqual(sample["title"], "fixture-session")

    def test_url_encoded_and_quoted_values(self):
        redactor = ReportRedactor({"Cookie": 'session="Secret+With/=End"; pin=123',
                                   "Authorization": "Bearer Plain Sample+Key"})
        for encoded in ("Secret%2BWith%2F%3DEnd", "Plain+Sample%2BKey", "Plain%20Sample%2BKey"):
            self.assertEqual(redactor.text("/" + encoded, "url"), "/[redacted]")
        self.assertEqual(redactor.text("123 abc123 1234 _123 123.", "title"), "[redacted] abc123 1234 _123 [redacted].")
        self.assertEqual(redactor.text("secret+with/=end", "host"), "[redacted]")
        self.assertEqual(redactor.text("secret+with/=end", "title"), "secret+with/=end")

    def test_credential_crossing_evidence_cutoff_is_masked_first(self):
        url = "https://store.example/"
        secret = "SyntheticFixturePrivateTail"
        prefix = "https://cdn.example/"
        source = prefix + "p" * (1590 - len(prefix) - len("External script ")) + secret
        response = Response(url, 200, [("Content-Type", "text/html")], f'<script src="{source}"></script>', 1)
        saved = []
        with patch.object(Client, "get", return_value=response):
            result = run_scan(url, DEFAULTS, auth={"Authorization": "Bearer " + secret}, update=saved.append)
        self.assertNotIn(secret[:9], json.dumps([result, *saved]))
        item = next(item for item in result["findings"] if item["rule"] == "content.sri")
        self.assertIn("[redacted]", item["evidence"])
        self.assertLessEqual(len(item["evidence"]), 1600)

    def test_requested_query_reflections_are_masked_in_titles_and_errors(self):
        base = "https://store.example/"
        target = base + "?session=sample+private+link+value"
        response = Response(target, 200, [("Content-Type", "text/html")], "<title>Welcome sample private link value</title>", 1)
        with patch.object(Client, "get", return_value=response):
            result = run_scan(target, {**DEFAULTS, "include_queries": True})
        self.assertEqual(result["pages"][0]["title"], "Welcome [redacted]")
        self.assertNotIn("sample+private", json.dumps(result))
        with patch.object(Client, "get", side_effect=NetworkError("Error sample private link value")):
            result = run_scan(target, {**DEFAULTS, "include_queries": True})
        self.assertEqual(result["errors"][0]["message"], "Error [redacted]")

    def test_bare_query_segments_and_fragments_are_private(self):
        url = "https://example.test/?opaque-private-value&lang=en&second-private#fragment"
        self.assertEqual(display_url(url), "https://example.test/?[redacted]&lang=[redacted]&[redacted]")

    def test_progress_and_one_off_final_outputs_agree(self):
        url = "https://example.test/"
        response = Response(url, 200, [("Content-Type", "text/html"), ("Set-Cookie", "id=private-session; Partitioned")],
                            "<title>private-session</title>", 1)
        with patch.object(Client, "get", return_value=response):
            saved = []
            progress = run_scan(url, DEFAULTS, update=saved.append)
            once = run_scan(url, DEFAULTS)
        for result in (progress, once, saved[-1]):
            self.assertEqual(result["pages"][0]["title"], "[redacted]")
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["findings"], progress["findings"])
            self.assertTrue(result["checked_rules"])
        self.assertTrue(progress["findings"])


class MemoryOnlyTests(unittest.TestCase):
    def test_does_not_create_or_reopen_data_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            location = Path(directory) / "does-not-exist"
            app = Application(location, memory_only=True)
            try:
                with app.store.connect() as db:
                    self.assertEqual(db.execute("PRAGMA database_list").fetchone()[2], "")
                    self.assertEqual(db.execute("PRAGMA temp_store").fetchone()[0], 2)
                app.start_demo_scan()
                self.assertIsNone(app.store.path)
                self.assertEqual(len(app.store.projects()), 1)
            finally:
                app.shutdown()
            self.assertFalse(location.exists())
            fresh = Application(location, memory_only=True)
            try:
                self.assertEqual(fresh.store.projects(), [])
            finally:
                fresh.shutdown()

    def test_memory_session_is_isolated_from_live_persistent_store(self):
        with tempfile.TemporaryDirectory() as directory:
            disk = Application(directory)
            session = Application(directory, memory_only=True)
            try:
                disk.store.save_project({"name": "Saved", "url": "https://example.test/"})
                self.assertEqual(session.store.projects(), [])

                def save(n):
                    p = session.store.save_project({"name": str(n), "url": "https://example.test/"})
                    ident = session.store.create_scan(p["id"], DEFAULTS, False)
                    return session.store.scan(ident)["project_id"]

                with ThreadPoolExecutor(max_workers=4) as workers:
                    ids = set(workers.map(save, range(12)))
                self.assertEqual(len(ids), 12)
                self.assertEqual({p["id"] for p in session.store.projects()}, ids)
                self.assertEqual([p["name"] for p in disk.store.projects()], ["Saved"])
            finally:
                session.shutdown()
                disk.shutdown()

    def test_memory_only_cli_serves_a_real_empty_dashboard_then_shuts_down(self):
        original = start.make_server
        started = threading.Event()
        servers = []

        def capture(app, port):
            server = original(app, port)
            servers.append(server)
            started.set()
            return server

        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            fake_entry = Path(folder) / "start.py"
            with patch.object(start, "__file__", str(fake_entry)), patch.object(start, "make_server", side_effect=capture), \
                    patch("sys.argv", ["start.py", "--port", "0", "--no-browser", "--memory-only"]), \
                    patch("webbrowser.open") as opener, redirect_stdout(output), ThreadPoolExecutor(max_workers=1) as pool:
                task = pool.submit(start.main)
                self.assertTrue(started.wait(5))
                server, = servers
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                try:
                    connection.request("GET", "/")
                    reply = connection.getresponse()
                    cookie = reply.getheader("Set-Cookie").split(";")[0]
                    self.assertIn(b"XA Website Security Checker", reply.read())
                    connection.request("GET", "/api/state", headers={"Cookie": cookie})
                    state = json.loads(connection.getresponse().read())
                    self.assertTrue(state["memory_only"])
                    self.assertEqual(state["projects"], [])
                finally:
                    connection.close()
                    server.shutdown()
                self.assertEqual(task.result(timeout=5), 0)
                opener.assert_not_called()
            self.assertIn("Memory only", output.getvalue())
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_memory_cli_error_does_not_write_or_print_sensitive_details(self):
        output = io.StringIO()
        for error in (ValueError, RuntimeError):
            with patch("sys.argv", ["start.py", "--memory-only"]), patch.object(start, "Application", side_effect=error("private-fixture")), redirect_stdout(output):
                self.assertEqual(start.main(), 1)
        self.assertNotIn("private-fixture", output.getvalue())
        self.assertIn("No crash log", output.getvalue())


class ComparisonTests(unittest.TestCase):
    def test_missing_observations_partition_without_copying_old_evidence(self):
        def sample(key):
            return {"url": f"https://example.test/{key}", "status": 200, "content_type": "text/html", "checked_rules": ["headers.csp"]}

        keys = ["same", "absent", "changed", "truncated", "different", "legacy", "duplicate", "recurring", "?id=[redacted]", "mime"]
        previous = {"status": "completed", "pages": [sample(key) for key in keys],
                    "findings": [{"id": key, "url": sample(key)["url"], "rule": "headers.csp"} for key in keys]}
        previous["findings"].append({"id": "nonpage", "rule": "tls.legacy"})
        previous["pages"][5].pop("checked_rules")
        result = {"status": "completed", "findings": [{"id": "recurring"}],
                  "pages": [sample("same"), {**sample("changed"), "status": 401}, {**sample("truncated"), "truncated": True},
                            {**sample("different"), "checked_rules": []}, sample("legacy"), sample("duplicate"), sample("duplicate"),
                            sample("?id=[redacted]"), {**sample("mime"), "content_type": "application/json"}]}
        self.assertEqual(compare_coverage(result, previous), {"same_check": 1, "page_missing": 1, "uncertain": 8})
        self.assertIsNone(compare_coverage(result, None))
        for status in ("partial", "failed", "interrupted", "running", "cancelled"):
            result["status"] = status
            self.assertIsNone(compare_coverage(result, previous))

    def test_history_and_report_do_not_claim_missing_checks_are_fixed(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            p = store.save_project({"name": "Site", "url": "https://example.test/"})
            for location in ("previous-private-path", "current"):
                response = Response(p["url"] + location, 200, [("Content-Type", "text/html")], "<title>Store</title>", 1)
                with patch.object(Client, "get", return_value=response):
                    result = run_scan(response.url, DEFAULTS)
                ident = store.create_scan(p["id"], DEFAULTS, False)
                store.update_scan(ident, result)
            scan = store.scan(ident)
            comparison = scan["result"]["comparison"]
            self.assertGreater(comparison["not_seen"], 0)
            self.assertEqual(comparison["coverage"]["page_missing"], comparison["not_seen"])
            self.assertEqual(sum(comparison["coverage"].values()), comparison["not_seen"])
            html = export_report(scan, p, "html")[0]
            self.assertIn(b"Page absent", html)
            self.assertNotIn(b"previous-private-path", html)
            self.assertNotIn(b"previous-private-path", export_report(scan, p, "json")[0])


class GuideTests(unittest.TestCase):
    def test_all_existing_rules_have_a_manual_follow_up(self):
        self.assertEqual(set(REVIEW_GUIDES), set(RULES))
        for rule, guide in REVIEW_GUIDES.items():
            self.assertTrue(guide["context"], rule)
            self.assertTrue(guide["verify"], rule)
            self.assertNotEqual(guide["verify"], RULES[rule][3])
        self.assertEqual(review_guides([{}, {"rule": "retired"}]), {})

    def test_guidance_is_once_per_rule_and_excluded_from_counts(self):
        response = Response("https://store.example/", 200, [("Content-Type", "text/html")], "<title>Store</title>", 4)
        with patch.object(Client, "get", return_value=response):
            result = run_scan(response.url, DEFAULTS)
        self.assertEqual(set(result["review_guides"]), {f["rule"] for f in result["findings"]})
        result["findings"] *= 2
        scan = {"result": result, "created_at": "today"}
        project = {"url": response.url, "name": "Fixture"}
        context = REVIEW_GUIDES["headers.csp"]["context"].encode()
        self.assertEqual(export_report(scan, project, "html")[0].count(context), 1)
        self.assertNotIn(context, export_report(scan, project, "summary")[0])
        self.assertIn(context, export_report(scan, project, "json")[0])


class CertificateTests(unittest.TestCase):
    def test_groups_by_endpoint_and_fingerprint(self):
        previous = {"status": "completed", "pages": [page()]}
        current = {"pages": [page(), page("A" * 64, "https://EXAMPLE.test:443/2"), page("b" * 64),
                             page(url="https://example.test:9443/"), page(verified=False)]}
        leaves = certificate_inventory(current, previous)
        self.assertEqual([leaf["pages"] for leaf in leaves], [2, 1, 1, 1])
        self.assertEqual([leaf["comparison"] for leaf in leaves],
                         ["Seen in baseline", "Newly observed", "No comparable sample", "No comparable sample"])
        self.assertFalse(leaves[-1]["verified"])

    def test_partial_untrusted_or_missing_prior_data_is_inconclusive(self):
        current = {"pages": [page()]}
        for previous in [None, {"status": "partial", "pages": [page()]},
                         {"status": "completed", "pages": [page(verified=False)]},
                         {"status": "completed", "pages": [page("")]}]:
            self.assertEqual(certificate_inventory(current, previous)[0]["comparison"], "No comparable sample")
        legacy = {"pages": [page(""), page(None), page(url="https://[::1]/"), {"url": "http://example.test/"}]}
        leaves = certificate_inventory(legacy)
        self.assertEqual(len(leaves), 3)
        self.assertIsNone(leaves[0]["fingerprint"])
        self.assertEqual(leaves[-1]["endpoint"], "[::1]:443")

    def test_compatible_history_compares_and_escapes_certificate_details(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            p = store.save_project({"name": "Example", "url": "https://example.test/"})
            ids = []
            for digest, auth in [("a", False), ("b", True), ("b", False)]:
                tls = page(digest * 64)["tls"]
                response = Response(p["url"], 200, [("Content-Type", "text/html")], "<title>Home</title>", 1, tls=tls)
                with patch.object(Client, "get", return_value=response):
                    result = run_scan(p["url"], DEFAULTS, auth={"Cookie": "fixture=example-cookie"} if auth else None)
                self.assertEqual(result["certificates"][0]["comparison"], "No comparable sample")
                ids.append(store.create_scan(p["id"], DEFAULTS, auth))
                store.update_scan(ids[-1], result)
            scan = store.scan(ids[-1])
            self.assertEqual(scan["result"]["comparison"]["baseline_id"], ids[0])
            self.assertEqual(scan["result"]["certificates"][0]["comparison"], "Newly observed")
            report = export_report(scan, p, "html")[0]
            self.assertIn(b"&lt;i&gt;Test issuer&lt;/i&gt;", report)
            self.assertIn(b"Jan  1 00:00:00 2040 GMT", report)
            self.assertNotIn(b"<i>Test issuer", report)
            self.assertNotIn(b"Test issuer", export_report(scan, p, "summary")[0])
