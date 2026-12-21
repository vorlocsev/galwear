import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from ext_extract import extract_file

@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "e2fsprogs required")
class ExtExtractTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "sample").write_bytes(b"galwear")
        (tree / "link").symlink_to("sample")
        self.image = self.root / "fs.img"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(tree), str(self.image), "8192"], check=True, capture_output=True)
        self.dst = self.root / "out"

    def test_extract(self):
        result = extract_file(self.image, "/sample", self.dst)
        self.assertEqual(self.dst.read_bytes(), b"galwear")
        self.assertEqual(result["sha256"], hashlib.sha256(b"galwear").hexdigest())

    def test_limit(self):
        with self.assertRaises(ValueError):
            extract_file(self.image, "/sample", self.dst, max_output=1)
        self.assertFalse(self.dst.exists())

    def test_symlink(self):
        with self.assertRaises(ValueError):
            extract_file(self.image, "/link", self.dst)

    def test_missing(self):
        with self.assertRaises(ValueError):
            extract_file(self.image, "/missing", self.dst)

    def test_invalid_path(self):
        with self.assertRaises(ValueError):
            extract_file(self.image, "/../sample", self.dst)
