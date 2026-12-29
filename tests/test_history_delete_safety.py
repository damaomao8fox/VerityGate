"""Run-history cleanup must not traverse unrelated paths or reparse points."""

from __future__ import annotations

import os
import sqlite3
import stat
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from veritygate.db import RunStore


class HistoryDeleteSafetyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.store = RunStore(self.root / "runs.sqlite3")
        self.store.initialize()
        self.artifacts = self.root / "evidence"
        self.artifacts.mkdir()
        self.run_id = uuid4().hex
        self.outside = self.root / "outside"
        self.outside.mkdir()
        (self.outside / "keep.txt").write_text("outside", encoding="utf-8")
        self.neighbor = self.artifacts / uuid4().hex
        self.neighbor.mkdir()
        (self.neighbor / "keep.txt").write_text("neighbor", encoding="utf-8")

    def seed(self, run_id=None):
        run_id = run_id or self.run_id
        self.store.create(run_id, "good", "mock")
        self.store.finish(run_id, "PASS", [], "Complete")

    def pending(self):
        with closing(sqlite3.connect(self.store.filepath)) as con:
            return [row[0] for row in con.execute("SELECT run_id FROM history_cleanup")]

    def assert_unrelated_evidence_intact(self):
        self.assertEqual((self.outside / "keep.txt").read_text(encoding="utf-8"), "outside")
        self.assertEqual((self.neighbor / "keep.txt").read_text(encoding="utf-8"), "neighbor")

    def directory_symlink(self, link, target):
        try:
            link.symlink_to(target, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"Creating a directory symlink is unavailable: {exc}")
        self.addCleanup(link.unlink)

    def assert_pending_after_delete_and_restart(self, artifacts):
        with self.assertLogs("veritygate.db", level="WARNING"):
            self.assertEqual(self.store.delete_finished(self.run_id, artifacts), "pending")
        self.assertIsNone(self.store.get(self.run_id))
        self.assertEqual(self.pending(), [self.run_id])
        with self.assertLogs("veritygate.db", level="WARNING"):
            RunStore(self.store.filepath).resume_history_cleanup(artifacts)
        self.assertEqual(self.pending(), [self.run_id])
        self.assert_unrelated_evidence_intact()

    def test_invalid_legacy_run_id_cannot_escape_evidence(self):
        run_id = "../outside"
        self.seed(run_id)
        before = self.store.get(run_id)
        with patch("veritygate.db.shutil.rmtree") as remove:
            with self.assertRaises(ValueError):
                self.store.delete_finished(run_id, self.artifacts)
            remove.assert_not_called()
        self.assertEqual(self.store.get(run_id), before)
        self.assertEqual(self.pending(), [])
        self.assert_unrelated_evidence_intact()

    def test_real_evidence_root_symlink_cannot_delete_redirected_target(self):
        self.seed()
        external_run = self.outside / self.run_id
        external_run.mkdir()
        sentinel = external_run / "keep.txt"
        sentinel.write_text("redirected run", encoding="utf-8")
        redirect = self.root / "redirected-evidence"
        self.directory_symlink(redirect, self.outside)
        with patch("veritygate.db.shutil.rmtree") as remove:
            self.assert_pending_after_delete_and_restart(redirect)
            remove.assert_not_called()
        self.assertTrue(redirect.is_symlink())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "redirected run")

    def test_real_run_directory_symlink_cannot_delete_external_target(self):
        self.seed()
        target = self.artifacts / self.run_id
        self.directory_symlink(target, self.outside)
        with patch("veritygate.db.shutil.rmtree") as remove:
            self.assert_pending_after_delete_and_restart(self.artifacts)
            remove.assert_not_called()
        self.assertTrue(target.is_symlink())

    def directory_junction(self, link, target):
        # CPython's Windows helper creates a junction without symlink privilege.
        try:
            from _winapi import CreateJunction
            CreateJunction(str(target), str(link))
        except (ImportError, OSError) as exc:
            self.skipTest(f"Creating a directory junction is unavailable: {exc}")
        self.addCleanup(link.rmdir)
        self.assertTrue(link.is_junction())

    @unittest.skipUnless(os.name == "nt", "Windows junction semantics")
    def test_real_evidence_root_junction_cannot_delete_redirected_target(self):
        self.seed()
        external_run = self.outside / self.run_id
        external_run.mkdir()
        sentinel = external_run / "keep.txt"
        sentinel.write_text("redirected run", encoding="utf-8")
        redirect = self.root / "redirected-evidence"
        self.directory_junction(redirect, self.outside)
        with patch("veritygate.db.shutil.rmtree") as remove:
            self.assert_pending_after_delete_and_restart(redirect)
            remove.assert_not_called()
        self.assertTrue(redirect.is_junction())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "redirected run")

    @unittest.skipUnless(os.name == "nt", "Windows junction semantics")
    def test_real_run_directory_junction_cannot_delete_external_target(self):
        self.seed()
        target = self.artifacts / self.run_id
        self.directory_junction(target, self.outside)
        with patch("veritygate.db.shutil.rmtree") as remove:
            self.assert_pending_after_delete_and_restart(self.artifacts)
            remove.assert_not_called()
        self.assertTrue(target.is_junction())

    def test_resolved_root_guard_with_simulated_redirect(self):
        # Always exercises the path guard, also where OS symlink creation
        # is unavailable. This is a mocked redirect, not a real symlink.
        self.seed()
        original = Path.resolve

        def resolve(path, *args, **kwargs):
            if path == self.artifacts:
                return self.outside
            return original(path, *args, **kwargs)

        with patch.object(Path, "resolve", resolve), patch("veritygate.db.shutil.rmtree") as remove:
            self.assert_pending_after_delete_and_restart(self.artifacts)
            remove.assert_not_called()

    def test_simulated_windows_reparse_point_is_not_traversed(self):
        # Exercise the Windows junction/reparse guard without elevation.
        # This is a simulated attribute, not an actual junction.
        self.seed()
        target = self.artifacts / self.run_id
        target.mkdir()
        sentinel = target / "keep.txt"
        sentinel.write_text("do not recurse", encoding="utf-8")
        original = Path.lstat

        def lstat(path, *args, **kwargs):
            if path == target:
                return SimpleNamespace(
                    st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                )
            return original(path, *args, **kwargs)

        with patch.object(Path, "lstat", lstat), patch("veritygate.db.shutil.rmtree") as remove:
            self.assert_pending_after_delete_and_restart(self.artifacts)
            remove.assert_not_called()
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "do not recurse")
