import pathlib
import tempfile
import unittest
from unittest.mock import patch
from super_extract import extract_partition

class ExtractTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.src = self.root / "super.img"
        self.src.touch()
        self.dst = self.root / "system.img"

    @patch("super_extract.inspect_super", return_value={"metadata":{"partitions":[{"name":"system_a","size":8}]}})
    @patch("super_extract.shutil.which", return_value="/usr/bin/lpunpack")
    @patch("super_extract.subprocess.run")
    def test_extract(self, run, which, inspect):
        def fake(args, **kwargs):
            (pathlib.Path(args[-1]) / "system_a.img").write_bytes(b"ANDROID!")
        run.side_effect = fake
        result = extract_partition(self.src, "system_a", self.dst)
        self.assertEqual(result["format"], "android_boot")
        self.assertEqual(self.dst.read_bytes(), b"ANDROID!")
        self.assertEqual(list(self.root.glob(".galwear-lp-*")), [])

    def test_invalid_name(self):
        with self.assertRaises(ValueError):
            extract_partition(self.src, "../bad", self.dst)

    @patch("super_extract.inspect_super", return_value={"metadata":{"partitions":[{"name":"system_a","size":8}]}})
    def test_limit(self, inspect):
        with self.assertRaises(ValueError):
            extract_partition(self.src, "system_a", self.dst, max_output=4)
        self.assertFalse(self.dst.exists())
