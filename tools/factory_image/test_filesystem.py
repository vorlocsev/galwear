from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from filesystem import capabilities, extract, validate_image

class FilesystemTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.image = Path(tmp.name) / "fs.img"
        self.dst = Path(tmp.name) / "out"

    @patch("filesystem.extract_file", return_value={"size": 1})
    def test_ext_dispatch(self, backend):
        self.image.write_bytes(bytes(1080) + bytes.fromhex("53ef"))
        self.assertEqual(extract(self.image, "/sample", self.dst)["format"], "ext4_family")
        backend.assert_called_once_with(self.image, "/sample", self.dst, 256 * 1024**2)

    @patch("filesystem.validate", return_value={"fsck_passed": True})
    def test_erofs_validation_only(self, backend):
        self.image.write_bytes(bytes(1024) + bytes.fromhex("e2e1f5e0"))
        self.assertFalse(capabilities(self.image)["extract_file"])
        self.assertTrue(validate_image(self.image)["fsck_passed"])
        with self.assertRaises(NotImplementedError):
            extract(self.image, "/sample", self.dst)
        self.assertFalse(self.dst.exists())

    def test_unknown(self):
        self.image.write_bytes(b"unknown")
        with self.assertRaises(NotImplementedError):
            extract(self.image, "/sample", self.dst)

    def test_invalid_limit(self):
        with self.assertRaises(ValueError):
            extract(self.image, "/sample", self.dst, 0)
