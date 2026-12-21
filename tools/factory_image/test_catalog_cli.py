import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from catalog_cli import catalog

class CatalogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.member = "vendor/lib/a.so"
        self.path = self.root / self.member
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"fixture")

    @patch("catalog_cli.inspect_dynamic")
    def test_pipeline(self, inspect):
        inspect.return_value = {"abi":"arm32", "type":"shared_or_pie", "soname":"a.so", "needed":[]}
        result = catalog(self.root, [self.member])
        self.assertEqual(result["records"][0]["sha256"], hashlib.sha256(b"fixture").hexdigest())
        self.assertIn("enabled: false", result["blueprint"])
        self.assertFalse(result["soong_build_verified"])

    @patch("catalog_cli.inspect_dynamic")
    def test_missing_dependency(self, inspect):
        inspect.return_value = {"abi":"arm32", "type":"shared_or_pie", "soname":"a.so", "needed":["missing.so"]}
        result = catalog(self.root, [self.member])
        self.assertIsNone(result["blueprint"])
        self.assertTrue(result["blueprint_blocker"])

    def test_symlink(self):
        self.path.unlink()
        self.path.symlink_to("/etc/passwd")
        with self.assertRaises(ValueError):
            catalog(self.root, [self.member])

    def test_invalid_path(self):
        with self.assertRaises(ValueError):
            catalog(self.root, ["../a.so"])
