"""Synthetic tests; no proprietary factory image required."""
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile

from inventory import inventory

def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()

class InventoryTests(unittest.TestCase):
    def test_image_hash(self):
        with zipfile.ZipFile(io.BytesIO(make_zip([("system.img", b"abc")]))) as z:
            rows = list(inventory(z))
        self.assertEqual(rows[0]["kind"], "image")
        self.assertEqual(rows[0]["sha256"], hashlib.sha256(b"abc").hexdigest())

    def test_image_format_and_full_hash(self):
        data = bytes.fromhex("3aff26ed") + b"x" * (2 * 1024 * 1024)
        with zipfile.ZipFile(io.BytesIO(make_zip([("system.img", data)]))) as z:
            row = list(inventory(z))[0]
        self.assertEqual(row["format"], "android_sparse")
        self.assertEqual(row["sha256"], hashlib.sha256(data).hexdigest())

    def test_nested_zip(self):
        nested = make_zip([("vendor.img", b"vendor")])
        with zipfile.ZipFile(io.BytesIO(make_zip([("image.zip", nested)]))) as z:
            rows = list(inventory(z))
        self.assertEqual([r["path"] for r in rows], ["image.zip", "image.zip!/vendor.img"])

    def test_duplicate_rejected(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            data = make_zip([("a.img", b"a"), ("a.img", b"b")])
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            with self.assertRaises(ValueError):
                list(inventory(z))

    def test_nested_limit(self):
        nested = make_zip([("a.img", b"a")])
        with zipfile.ZipFile(io.BytesIO(make_zip([("image.zip", nested)]))) as z:
            with self.assertRaises(ValueError):
                list(inventory(z, max_nested=1))

    def test_invalid_nested_zip(self):
        with zipfile.ZipFile(io.BytesIO(make_zip([("image.zip", b"invalid")]))) as z:
            with self.assertRaises(zipfile.BadZipFile):
                list(inventory(z))

    def test_cli_hash_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = pathlib.Path(tmp) / "factory.zip"
            data = make_zip([("system.img", b"abc")])
            archive.write_bytes(data)
            cmd = [sys.executable, str(pathlib.Path(__file__).with_name("inventory.py")), str(archive)]
            result = subprocess.run(cmd + ["--expected-sha256", hashlib.sha256(data).hexdigest()], capture_output=True, text=True, check=True)
            report = json.loads(result.stdout)
            self.assertTrue(report["expected_hash_matched"])
            self.assertFalse(report["device_identity_verified"])
            bad = subprocess.run(cmd + ["--expected-sha256", "0" * 64], capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, b"")

if __name__ == "__main__":
    unittest.main()
