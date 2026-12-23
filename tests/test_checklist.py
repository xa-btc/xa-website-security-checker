import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from tester.checklist import CONTROLS
from tester.reports import export_report
from tester.scanner import DEFAULTS
from tester.storage import Store


class ChecklistTests(unittest.TestCase):
    def test_review_never_enters_scan_history_or_exports(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store(folder)
            first = store.save_project({"name": "One", "url": "https://one.example/"})
            second = store.save_project({"name": "Two", "url": "https://two.example/"})
            ident = store.create_scan(first["id"], DEFAULTS, False)
            result = store.scan(ident)["result"]
            result.update(status="completed", phase="Finished")
            store.update_scan(ident, result)
            original = store.scan(ident)
            store.save_control(first["id"], "sessions", "needs_work", "PRIVATE-NOTE-11", 0)
            store = Store(folder)
            items = {row["id"]: row for row in store.checklist(first["id"])["controls"]}
            self.assertEqual(set(items), set(CONTROLS))
            self.assertEqual(items["sessions"]["note"], "PRIVATE-NOTE-11")
            self.assertEqual(items["sessions"]["status"], "needs_work")
            self.assertTrue(items["sessions"]["updated_at"])
            self.assertEqual(items["sessions"]["revision"], 1)
            self.assertTrue(all(item["status"] == "unreviewed" for item in store.checklist(second["id"])["controls"]))
            self.assertNotIn("PRIVATE-NOTE", json.dumps(store.projects()))
            self.assertEqual(store.scan(ident), original)
            for kind in ("json", "csv", "summary", "html"):
                self.assertNotIn(b"PRIVATE-NOTE", export_report(store.scan(ident), first, kind)[0])

    def test_validation_and_reopen(self):
        store = Store(None, memory_only=True)
        self.addCleanup(store.close)
        pid = store.save_project({"name": "Site", "url": "https://site.example/"})["id"]
        with self.assertRaises(ValueError):
            store.checklist("missing")
        for args in [
            ("missing", "sessions", "reviewed", "", 0),
            (pid, "other", "reviewed", "", 0),
            (pid, "sessions", "automatic", "", 0),
            (pid, "sessions", "reviewed", "x" * 2001, 0),
            (pid, "sessions", "reviewed", None, 0),
            (pid, "sessions", "reviewed", "", False),
            (pid, "sessions", "reviewed", "", -1),
            (pid, "sessions", "reviewed", "", 2**63),
            (pid, "sessions", "reviewed", "", 7),
        ]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                store.save_control(*args)
        store.save_control(pid, "sessions", "not_applicable", "No accounts", 0)
        store.save_control(pid, "sessions", "unreviewed", "", 1)
        row = next(c for c in store.checklist(pid)["controls"] if c["id"] == "sessions")
        self.assertEqual((row["note"], row["revision"], row["status"]), ("", 2, "unreviewed"))

    def test_concurrent_writers_cannot_overwrite_another_review(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store(folder)
            pid = store.save_project({"name": "Site", "url": "https://site.example/"})["id"]

            def save(note):
                try:
                    store.save_control(pid, "sessions", "reviewed", note, revision)
                except ValueError as exc:
                    self.assertIn("another window", str(exc))
                    return None
                return note

            for revision in (0, 1):
                with ThreadPoolExecutor(max_workers=2) as workers:
                    winners = [value for value in workers.map(save, ["first", "second"]) if value]
                self.assertEqual(len(winners), 1)
                row = next(c for c in store.checklist(pid)["controls"] if c["id"] == "sessions")
                self.assertEqual(row["note"], winners[0])
                self.assertEqual(row["revision"], revision + 1)
