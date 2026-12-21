from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from erofs import validate

class ErofsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.image = self.root / "fs.img"

    def test_wrong_format(self):
        self.image.write_bytes(b"invalid")
        with self.assertRaises(ValueError):
            validate(self.image)

    @patch("erofs.shutil.which", return_value=None)
    def test_missing_tool(self, which):
        self.image.write_bytes(bytes(1024) + bytes.fromhex("e2e1f5e0"))
        with self.assertRaises(FileNotFoundError):
            validate(self.image)

    @patch("erofs.shutil.which", return_value="/usr/bin/fsck.erofs")
    @patch("erofs.subprocess.run", side_effect=subprocess.CalledProcessError(1, "fsck.erofs"))
    def test_failed_check(self, run, which):
        self.image.write_bytes(bytes(1024) + bytes.fromhex("e2e1f5e0"))
        with self.assertRaises(subprocess.CalledProcessError):
            validate(self.image)

    @unittest.skipUnless(shutil.which("mkfs.erofs") and shutil.which("fsck.erofs"), "erofs-utils required")
    def test_real_image(self):
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "sample").write_bytes(b"galwear")
        subprocess.run(["mkfs.erofs", str(self.image), str(tree)], check=True, capture_output=True)
        report = validate(self.image)
        self.assertTrue(report["fsck_passed"])
        self.assertFalse(report["extraction_performed"])
