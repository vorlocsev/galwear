#!/usr/bin/env python3
"""Offline regression tests using a disposable synthetic Git checkout.

Synthetic pins are substituted only in these tests; passing does not establish
AOSP source authenticity, Soong compatibility, or device readiness.
"""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import prepare_init_parser_smoke as stage


class CheckedInCandidateTests(unittest.TestCase):
    def test_candidate_matches_production_pin(self):
        candidate = Path(stage.__file__).resolve().with_name(stage.TEST)
        self.assertEqual(stage.TEST_BLOB, stage.blob(candidate.read_bytes()))

    def test_git_blob_hash_matches_git(self):
        payload = b"galwear\n"
        expected = subprocess.check_output(
            ["git", "hash-object", "--stdin"], input=payload
        ).decode().strip()
        self.assertEqual(expected, stage.blob(payload))


class SyntheticCheckoutTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "aosp"
        self.core = self.root / "system" / "core"
        self.init = self.core / "init"
        self.init.mkdir(parents=True)
        self.bp = self.init / "Android.bp"
        self.original = b'// synthetic Soong fixture\n'
        self.bp.write_bytes(self.original)
        self.dest = self.init / stage.TEST
        self.source_dir = self.base / "tools"
        self.source_dir.mkdir()
        self.source = self.source_dir / stage.TEST
        self.candidate = b"// synthetic C++ fixture\n"
        self.source.write_bytes(self.candidate)
        self.git("init", "-q")
        self.git("config", "user.name", "GalWear fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "core.autocrlf", "false")
        self.git("add", "init/Android.bp")
        self.git("commit", "-qm", "synthetic baseline")
        self.git("tag", stage.TAG)
        self.pins = {
            "__file__": str(self.source_dir / "prepare_init_parser_smoke.py"),
            "INIT_TREE": self.git("rev-parse", "HEAD:init"),
            "BP_BLOB": stage.blob(self.original),
            "TEST_BLOB": stage.blob(self.candidate),
        }
        mock = patch.multiple(stage, **self.pins)
        mock.start()
        self.addCleanup(mock.stop)

    def git(self, *args):
        return stage.git(self.core, *args)

    def assert_unmodified(self):
        self.assertEqual(self.original, self.bp.read_bytes())
        self.assertFalse(self.dest.exists())
        self.assertFalse(self.dest.is_symlink())

    def test_preflight_is_read_only(self):
        report = stage.prepare(self.root, False)
        self.assertEqual("PREFLIGHT_ONLY", report["status"])
        self.assertEqual(self.git("rev-parse", "HEAD"), report["system_core_commit"])
        for field in ("build_executed", "tests_executed",
                      "factory_parse_verified", "safe_to_flash"):
            self.assertIs(False, report[field])
        self.assert_unmodified()
        self.assertEqual("", self.git("status", "--porcelain"))

    def test_apply_stages_only_expected_files(self):
        planned = stage.prepare(self.root, False)
        report = stage.prepare(self.root, True)
        self.assertEqual("STAGED_UNBUILT", report["status"])
        self.assertEqual(self.candidate, self.dest.read_bytes())
        self.assertEqual(self.original + stage.STANZA, self.bp.read_bytes())
        self.assertEqual(planned["planned_bp_sha256"], report["planned_bp_sha256"])
        self.assertEqual(hashlib.sha256(self.bp.read_bytes()).hexdigest(),
                         report["planned_bp_sha256"])
        self.assertFalse(report["safe_to_flash"])
        changed = self.git("status", "--porcelain", "--untracked-files=all")
        self.assertEqual({"M init/Android.bp", "?? init/" + stage.TEST},
                         {line.strip() for line in changed.splitlines()})

    def test_wrong_tree_refused(self):
        with patch.object(stage, "INIT_TREE", "0" * 40):
            with self.assertRaisesRegex(RuntimeError, "pinned init tree"):
                stage.prepare(self.root, True)
        self.assert_unmodified()

    def test_wrong_bp_pin_refused(self):
        with patch.object(stage, "BP_BLOB", "0" * 40):
            with self.assertRaisesRegex(RuntimeError, "Android.bp blob mismatch"):
                stage.prepare(self.root, True)
        self.assert_unmodified()

    def test_wrong_candidate_refused(self):
        self.source.write_bytes(b"tampered candidate")
        with self.assertRaisesRegex(RuntimeError, "Candidate blob mismatch"):
            stage.prepare(self.root, True)
        self.assert_unmodified()

    def test_missing_tag_refused(self):
        self.git("tag", "-d", stage.TAG)
        with self.assertRaises(subprocess.CalledProcessError):
            stage.prepare(self.root, True)
        self.assert_unmodified()

    def test_wrong_head_refused(self):
        self.git("commit", "--allow-empty", "-qm", "different HEAD")
        with self.assertRaisesRegex(RuntimeError, "HEAD must equal"):
            stage.prepare(self.root, True)
        self.assert_unmodified()

    def test_dirty_checkout_refused(self):
        self.bp.write_bytes(b"local edits")
        with self.assertRaisesRegex(RuntimeError, "checkout must be clean"):
            stage.prepare(self.root, True)
        self.assertEqual(b"local edits", self.bp.read_bytes())
        self.assertFalse(self.dest.exists())

    def test_existing_destination_refused_even_if_ignored(self):
        exclude = Path(self.git("rev-parse", "--absolute-git-dir")) / "info" / "exclude"
        with exclude.open("a", encoding="utf-8") as stream:
            stream.write("\n/init/" + stage.TEST + "\n")
        self.dest.write_bytes(b"existing")
        with self.assertRaisesRegex(RuntimeError, "destination exists"):
            stage.prepare(self.root, True)
        self.assertEqual(b"existing", self.dest.read_bytes())
        self.assertEqual(self.original, self.bp.read_bytes())

    def test_symlink_candidate_refused(self):
        self.source.unlink()
        self.source.symlink_to(self.bp)
        with self.assertRaisesRegex(RuntimeError, "Symlink refused"):
            stage.prepare(self.root, True)
        self.assert_unmodified()

    def test_repeated_apply_refused_without_overwrite(self):
        stage.prepare(self.root, True)
        staged = self.bp.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "checkout must be clean"):
            stage.prepare(self.root, True)
        self.assertEqual(staged, self.bp.read_bytes())
        self.assertEqual(self.candidate, self.dest.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
