"""History deletion must never expose a surviving run with only some evidence."""
from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from veritygate.api import create_app


class HistoryDeleteRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name).resolve()
        self.app = create_app(data_dir=self.data)
        self.run_id = uuid4().hex
        self.url = f"/api/runs/{self.run_id}"
        self.folder = self.data / "evidence" / self.run_id

    def seed(self, *, finished=True):
        store = self.app.state.store
        store.create(self.run_id, "good", "mock")
        self.folder.mkdir()
        for name in ("first.png", "locked.png"):
            (self.folder / name).write_bytes(name.encode("ascii"))
        if finished:
            store.finish(self.run_id, "PASS", [], "Done")

    def pending(self):
        with closing(sqlite3.connect(self.data / "runs.sqlite3")) as con:
            return [r[0] for r in con.execute("SELECT run_id FROM history_cleanup")]

    def test_active_record_is_not_deleted(self):
        with TestClient(self.app) as c:
            self.seed(finished=False)
            self.assertEqual(c.delete(self.url + "/history").status_code, 409)
            self.assertEqual(c.get(self.url).status_code, 200)
            self.assertEqual((self.folder / "first.png").read_bytes(), b"first.png")
            self.assertEqual((self.folder / "locked.png").read_bytes(), b"locked.png")
            self.assertEqual(self.pending(), [])

    def test_clean_delete(self):
        with TestClient(self.app) as c:
            self.seed()
            response = c.delete(self.url + "/history")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {"id": self.run_id, "cleanup_pending": False})
            self.assertFalse(self.folder.exists())
            self.assertEqual(self.pending(), [])
            self.assertEqual(c.get(self.url).status_code, 404)

    def test_intent_write_failure_rolls_back_without_touching_files(self):
        with TestClient(self.app) as c:
            self.seed()
            before = c.get(self.url).json()
            with closing(sqlite3.connect(self.data / "runs.sqlite3")) as con:
                con.execute("""CREATE TRIGGER fail_job BEFORE INSERT ON history_cleanup BEGIN
                               SELECT RAISE(ABORT, 'test intent failure'); END""")
                con.commit()
            with self.assertLogs("veritygate.api", level="ERROR"):
                response = c.delete(self.url + "/history")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(c.get(self.url).json(), before)
            self.assertEqual((self.folder / "first.png").read_bytes(), b"first.png")
            self.assertEqual((self.folder / "locked.png").read_bytes(), b"locked.png")
            self.assertEqual(self.pending(), [])

    def test_partial_cleanup_is_reported_and_retried_at_startup(self):
        with TestClient(self.app) as c:
            self.seed()
            sibling = self.folder.with_name(uuid4().hex)
            sibling.mkdir()
            (sibling / "keep.txt").write_text("untouched")

            def locked(folder):
                self.assertEqual(folder, self.folder)
                (folder / "first.png").unlink()
                raise PermissionError("locked.png is in use")

            with patch("veritygate.db.shutil.rmtree", side_effect=locked), self.assertLogs("veritygate.db"):
                response = c.delete(self.url + "/history")
            self.assertEqual(response.status_code, 202)
            self.assertTrue(response.json()["cleanup_pending"])
            self.assertTrue(response.json()["message"])
            self.assertEqual(c.get(self.url).status_code, 404)
            self.assertEqual((self.folder / "locked.png").read_bytes(), b"locked.png")
            self.assertEqual(self.pending(), [self.run_id])

        # A refresh after a still-locked restart must be able to restore the notice.
        with (patch("veritygate.db.shutil.rmtree", side_effect=PermissionError("still locked")),
              self.assertLogs("veritygate.db"), TestClient(create_app(data_dir=self.data)) as c):
            health = c.get("/api/health").json()
            self.assertEqual(health["pending_history_cleanup_count"], 1)
            self.assertNotIn(self.run_id, str(health))
            self.assertEqual(c.get(self.url).status_code, 404)

        with TestClient(create_app(data_dir=self.data)) as c:
            self.assertEqual(c.get("/api/health").json()["pending_history_cleanup_count"], 0)
            self.assertEqual(c.get(self.url).status_code, 404)
            self.assertFalse(self.folder.exists())
            self.assertEqual(self.pending(), [])
            self.assertEqual((sibling / "keep.txt").read_text(), "untouched")

    @unittest.skipUnless(sys.platform == "win32", "requires native Windows file sharing")
    def test_native_file_lock_returns_pending_until_restart(self):
        with TestClient(self.app) as c:
            self.seed()
            with (self.folder / "locked.png").open("rb") as held, self.assertLogs("veritygate.db"):
                response = c.delete(self.url + "/history")
                self.assertEqual(response.status_code, 202)
                self.assertTrue(response.json()["cleanup_pending"])
                self.assertEqual(held.read(), b"locked.png")
            self.assertEqual(c.get(self.url).status_code, 404)
            self.assertEqual(self.pending(), [self.run_id])

        with TestClient(create_app(data_dir=self.data)):
            self.assertFalse(self.folder.exists())
            self.assertEqual(self.pending(), [])

    def test_restart_acknowledges_already_removed_files(self):
        with TestClient(self.app) as c:
            self.seed()
            self.assertEqual(c.delete(self.url + "/history").status_code, 200)
            # Model a process exit between successful removal and SQL acknowledgement.
            with closing(sqlite3.connect(self.data / "runs.sqlite3")) as con:
                con.execute("INSERT INTO history_cleanup VALUES (?)", (self.run_id,))
                con.commit()
        with TestClient(create_app(data_dir=self.data)):
            self.assertFalse(self.folder.exists())
            self.assertEqual(self.pending(), [])

    def test_restart_after_commit_before_first_cleanup_respects_restored_record(self):
        with TestClient(self.app):
            self.seed()
            store = self.app.state.store
            with patch.object(store, "_clean_history_files", side_effect=RuntimeError("process stopped")):
                with self.assertRaisesRegex(RuntimeError, "process stopped"):
                    store.delete_finished(self.run_id, self.folder.parent)
            self.assertEqual(self.pending(), [self.run_id])
            self.assertIsNone(store.get(self.run_id))
            # Simulate a restored live record. Even a stale durable cleanup job
            # must never remove its evidence.
            store.create(self.run_id, "good", "mock")
            store.finish(self.run_id, "PASS", [], "Restored")

        with self.assertLogs("veritygate.db"), TestClient(create_app(data_dir=self.data)) as c:
            self.assertEqual(c.get(self.url).status_code, 200)
            self.assertEqual((self.folder / "first.png").read_bytes(), b"first.png")
            self.assertEqual((self.folder / "locked.png").read_bytes(), b"locked.png")
            self.assertEqual(self.pending(), [])
