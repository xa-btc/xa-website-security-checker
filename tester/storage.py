from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .checklist import CONTROLS, STATUSES, checklist_rows
from .network import normalize_url
from .review import certificate_inventory, compare_coverage, review_guides
from .scanner import validate_options
from . import DETECTOR_REVISION
from .rules import REVIEW_STATUSES, summarize_findings


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _decode_snapshot(raw):
    """Return None for unreadable scan JSON. Do not repair a user's stored record in place."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("options"), dict):
        return None
    if not isinstance(data.get("status"), str) or not isinstance(data.get("requests"), int):
        return None
    # Early exports can omit empty error and coverage collections.
    data.setdefault("errors", [])
    for key in ("findings", "pages", "errors"):
        rows = data.get(key)
        if not isinstance(rows, list) or not all(isinstance(item, dict) for item in rows):
            return None
    if any(not isinstance(f.get("id"), str) for f in data["findings"]):
        return None
    for key in ("limitations", "checked_rules", "skipped"):
        if not isinstance(data.setdefault(key, []), list):
            return None
    return data


def _unreadable_snapshot():
    return {
        "status": "failed", "phase": "Saved scan unavailable", "unreadable": True,
        "pages": [], "findings": [], "checked_rules": [], "skipped": [], "limitations": [],
        "requests": 0, "duration_seconds": 0, "options": {}, "auth_used": None,
        "errors": [{"url": "Local history", "message": "The saved scan could not be read. Its original record was left unchanged. Counts and coverage are unavailable. Review a backup before attempting recovery."}],
    }


class Store:
    def __init__(self, directory, *, memory_only=False):
        self.memory_only = memory_only
        self._unsaved_failures = set()
        self._failure_lock = threading.Lock()
        self._summary_lock = threading.Lock()
        self._summaries = {}
        if memory_only:
            # A single connection keeps the in-memory database alive between worker
            # and dashboard requests. Serialize transactions across those threads.
            self.path = None
            self._lock = threading.Lock()
            self._db = sqlite3.connect(":memory:", check_same_thread=False)
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA temp_store=MEMORY")
        else:
            Path(directory).mkdir(parents=True, exist_ok=True)
            self.path = Path(directory) / "website-tester.sqlite3"
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, options TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, project_id TEXT NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL, result TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS manual_reviews(
                    project_id TEXT NOT NULL, control_id TEXT NOT NULL, status TEXT NOT NULL,
                    note TEXT NOT NULL, updated_at TEXT NOT NULL, revision INTEGER NOT NULL,
                    PRIMARY KEY(project_id, control_id)
                );
                CREATE TABLE IF NOT EXISTS triage(project_id TEXT NOT NULL, finding_id TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL, PRIMARY KEY(project_id,finding_id));
            """)
            for row in db.execute("SELECT id,result FROM scans WHERE status IN ('running','queued')").fetchall():
                result = _decode_snapshot(row["result"])
                if result is None:
                    continue
                result.update(status="interrupted", phase="Application stopped before completion")
                db.execute("UPDATE scans SET status=?,result=? WHERE id=?", ("interrupted", json.dumps(result), row["id"]))

    def close(self):
        if self.memory_only:
            with self._lock:
                self._db.close()

    @contextmanager
    def connect(self):
        if self.memory_only:
            with self._lock, self._db:
                yield self._db
            return
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def projects(self):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM projects ORDER BY created_at DESC,rowid DESC").fetchall()
        return [{**dict(r), "options": validate_options(json.loads(r["options"]))} for r in rows]

    def project(self, ident):
        return next((p for p in self.projects() if p["id"] == ident), None)

    def save_project(self, values, ident=None):
        name = str(values.get("name", "")).strip()
        if not 1 <= len(name) <= 100:
            raise ValueError("Website name must be 1–100 characters.")
        url = normalize_url(str(values.get("url", "")))
        if "?" in url:
            raise ValueError("Save a URL without a query string. Enable query crawling separately if needed.")
        options = validate_options(values.get("options", {}))
        with self.connect() as db:
            if ident:
                old = db.execute("SELECT url FROM projects WHERE id=?", (ident,)).fetchone()
                if not old:
                    raise ValueError("Website not found.")
                if old["url"] != url:
                    raise ValueError("Add a new website to change the target URL; this preserves history and triage boundaries.")
                db.execute("UPDATE projects SET name=?,options=? WHERE id=?", (name, json.dumps(options), ident))
            else:
                ident = uuid.uuid4().hex
                db.execute("INSERT INTO projects VALUES(?,?,?,?,?)", (ident, name, url, json.dumps(options), now()))
        return self.project(ident)

    def checklist(self, project_id):
        with self.connect() as db:
            if not db.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone():
                raise ValueError("Website not found.")
            saved = {r["control_id"]: dict(r) for r in db.execute(
                "SELECT control_id,status,note,updated_at,revision FROM manual_reviews WHERE project_id=?", (project_id,))}
        return {"controls": checklist_rows(saved), "statuses": STATUSES}

    def save_control(self, project_id, control_id, status, note, revision):
        if not isinstance(control_id, str) or control_id not in CONTROLS or not isinstance(status, str) or status not in STATUSES:
            raise ValueError("Unknown checklist item or status.")
        if not isinstance(note, str) or len(note) > 2000 or "\0" in note:
            raise ValueError("Use a text note of at most 2,000 characters.")
        if type(revision) is not int or not 0 <= revision < 2**63 - 1:
            raise ValueError("Invalid review revision.")
        with self.connect() as db:
            if not db.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone():
                raise ValueError("Website not found.")
            if revision == 0:
                cursor = db.execute(
                    "INSERT INTO manual_reviews(project_id,control_id,status,note,updated_at,revision) VALUES(?,?,?,?,?,1) "
                    "ON CONFLICT(project_id,control_id) DO NOTHING", (project_id, control_id, status, note, now()))
            else:
                cursor = db.execute(
                    "UPDATE manual_reviews SET status=?,note=?,updated_at=?,revision=revision+1 "
                    "WHERE project_id=? AND control_id=? AND revision=?",
                    (status, note, now(), project_id, control_id, revision))
            if cursor.rowcount != 1:
                raise ValueError("This item changed in another window. Copy your draft, close the dialog and refresh the checklist.")

    def create_scan(self, project_id, options, auth_used):
        ident = uuid.uuid4().hex
        result = {"status": "queued", "phase": "Waiting for scanner", "findings": [], "pages": [], "errors": [], "skipped": [], "checked_rules": [], "limitations": [], "requests": 0, "duration_seconds": 0, "options": options, "auth_used": auth_used}
        result["detector_revision"] = DETECTOR_REVISION
        with self.connect() as db:
            db.execute("INSERT INTO scans VALUES(?,?,?,?,?)", (ident, project_id, now(), "queued", json.dumps(result)))
        return ident

    def update_scan(self, ident, result):
        with self.connect() as db:
            db.execute("UPDATE scans SET status=?,result=? WHERE id=?", (result["status"], json.dumps(result), ident))
        with self._summary_lock:
            self._summaries.pop(ident, None)

    @staticmethod
    def _failure_snapshot(data, saved):
        data.update(status="failed", phase="Stopped before completion")
        message = "The scan stopped unexpectedly. Only the last saved observations are available."
        if not saved:
            message += " The final status could not be saved. Check local storage before retrying."
        data.setdefault("errors", []).append({"url": "Local dashboard", "message": message})
        return data

    def fail_scan(self, ident):
        """Preserve the last safe snapshot if the worker or its final save failed."""
        try:
            with self.connect() as db:
                row = db.execute("SELECT result FROM scans WHERE id=? AND status IN ('queued','running')", (ident,)).fetchone()
                if row:
                    data = _decode_snapshot(row["result"])
                    if data is None:
                        return
                    self._failure_snapshot(data, saved=True)
                    db.execute("UPDATE scans SET status='failed',result=? WHERE id=? AND status IN ('queued','running')",
                               (json.dumps(data), ident))
        except (sqlite3.Error, OSError):
            # A read-only database can still serve history. Avoid a phantom
            # running job until startup recovery marks the old row interrupted.
            with self._failure_lock:
                self._unsaved_failures.add(ident)

    def _read_result(self, row):
        data = _decode_snapshot(row["result"])
        if data is None:
            return _unreadable_snapshot()
        if row["status"] in ("queued", "running"):
            with self._failure_lock:
                if row["id"] in self._unsaved_failures:
                    self._failure_snapshot(data, saved=False)
        return data

    def scans(self, project_id):
        # The dashboard polls this list frequently. Retain only the four numbers
        # needed for completed rows, never the full reports or their private text.
        answer = []
        with self._summary_lock, self.connect() as db:
            rows = db.execute("SELECT id,created_at,status FROM scans WHERE project_id=? ORDER BY created_at DESC,rowid DESC", (project_id,))
            for row in rows:
                ident, status = row["id"], row["status"]
                unreadable = False
                counts = self._summaries.get(ident) if status == "completed" else None
                if counts is None:
                    record = db.execute("SELECT id,status,result FROM scans WHERE id=?", (ident,)).fetchone()
                    data = self._read_result(record)
                    status = data["status"]
                    unreadable = bool(data.get("unreadable"))
                    counts = (len(data["findings"]), len(data["pages"]), data["requests"], data.get("duration_seconds", 0))
                    if status == "completed":
                        self._summaries[ident] = counts
                answer.append({"id": ident, "created_at": row["created_at"], "status": status, "unreadable": unreadable,
                               "findings": counts[0], "pages": counts[1], "requests": counts[2], "duration_seconds": counts[3]})
        return answer

    def scan(self, ident):
        with self.connect() as db:
            row = db.execute("SELECT * FROM scans WHERE id=?", (ident,)).fetchone()
            if not row:
                return None
            data = self._read_result(row)
            result = {**dict(row), "result": data, "status": data["status"]}
            states = {r["finding_id"]: dict(r) for r in db.execute("SELECT * FROM triage WHERE project_id=?", (row["project_id"],))}
            baseline = previous = None
            # Stop reading history at the first compatible completed scan.
            candidates = db.execute("SELECT id,created_at,result FROM scans WHERE project_id=? AND rowid<(SELECT rowid FROM scans WHERE id=?) AND status='completed' ORDER BY rowid DESC", (row["project_id"], ident))
            for candidate in candidates:
                if data.get("unreadable"):
                    break
                past = _decode_snapshot(candidate["result"])
                if not past or past.get("status") != "completed":
                    continue
                if (past["options"] == data["options"]
                        and past.get("auth_used") == data.get("auth_used")
                        and past.get("detector_revision", 1) == data.get("detector_revision", 1)):
                    baseline, previous = candidate, past
                    break
        old = {f["id"] for f in previous["findings"]} if baseline else None
        data["certificates"] = certificate_inventory(data, previous)
        data["review_guides"] = review_guides(data["findings"])
        for f in data["findings"]:
            state = states.get(f["id"], {})
            f.update(status=state.get("status", "open"), note=state.get("note", ""), change=("new" if f["id"] not in old else "recurring") if old is not None else "first scan")
        current = {f["id"] for f in data["findings"]}
        data["finding_groups"] = summarize_findings(data["findings"])
        data["comparison"] = {"baseline_id": baseline["id"] if baseline else None, "new": len(current - old) if old is not None else None, "not_seen": len(old - current) if old is not None and data["status"] == "completed" else None, "note": "Compared with the previous completed scan using matching detector revision, options and authentication presence. Accounts and crawl coverage can differ; not seen does not mean fixed."}
        comparison = data["comparison"]
        comparison["baseline_created_at"] = baseline["created_at"] if baseline else None
        comparison["coverage"] = compare_coverage(data, previous)
        if baseline is None:
            comparison["note"] = "No earlier completed scan matches this detector revision, settings and authentication presence."
        elif data["status"] != "completed":
            comparison["note"] = "This scan is incomplete. New observations are provisional and missing findings are not counted."

        def open_ports(result):
            return {(r["address"], r["port"]) for r in (result.get("network") or {}).get("observations", []) if r["state"] == "open"}
        if baseline and data.get("network"):
            data["comparison"]["new_open_ports"] = [f"{a}:{p}" for a, p in sorted(open_ports(data) - open_ports(previous))]
        return result

    def set_triage(self, project_id, finding_id, status, note):
        if not isinstance(status, str) or status not in REVIEW_STATUSES or not isinstance(note, str) or len(note) > 2000:
            raise ValueError("Invalid finding status or note (maximum 2,000 characters).")
        with self.connect() as db:
            db.execute("INSERT INTO triage VALUES(?,?,?,?) ON CONFLICT(project_id,finding_id) DO UPDATE SET status=excluded.status,note=excluded.note", (project_id, finding_id, status, note))
