import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class SyncGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name)
        self.ws = self.base / "workspace"
        self.ws.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.marker = self.base / "repo-called"
        fake = self.bin / "repo"
        fake.write_text('#!/bin/sh\ntouch "$REPO_MARKER"\nexit 99\n')
        fake.chmod(0o755)
        self.env = {**os.environ, "PATH": str(self.bin)+":"+os.environ["PATH"], "REPO_MARKER": str(self.marker)}

    def reject(self, script, *args, env=None):
        result = subprocess.run(["bash", str(ROOT / "build" / script), *map(str,args)],
                                env=env or self.env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists())

    def test_init_nonempty(self):
        (self.ws / "existing").write_text("preserve")
        self.reject("aosp15-init.sh", self.ws)
        self.assertEqual((self.ws / "existing").read_text(), "preserve")

    def test_init_repository(self):
        self.reject("aosp15-init.sh", ROOT)

    def test_sync_without_confirmation(self):
        self.reject("aosp15-sync.sh", self.ws)

    def test_sync_invalid_jobs(self):
        self.reject("aosp15-sync.sh", self.ws, "--confirm-sync", env={**self.env, "AOSP_SYNC_JOBS":"99"})

    def test_sync_uninitialized(self):
        self.reject("aosp15-sync.sh", self.ws, "--confirm-sync")

if __name__ == "__main__":
    unittest.main()
