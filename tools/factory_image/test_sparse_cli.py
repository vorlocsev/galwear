import pathlib
import tempfile
import unittest
from sparse_cli import convert
from test_sparse import image, chunk

class SparseCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.src = self.root / "source.img"
        self.dst = self.root / "raw.img"
        self.src.write_bytes(image([chunk(0xCAC3, 3)]))

    def test_success(self):
        self.assertEqual(convert(self.src, self.dst)["size"], 12)
        self.assertEqual(self.dst.read_bytes(), bytes(12))
        self.assertEqual(list(self.root.glob(".galwear-*")), [])

    def test_no_overwrite(self):
        self.dst.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            convert(self.src, self.dst)
        self.assertEqual(self.dst.read_bytes(), b"keep")

    def test_invalid_cleanup(self):
        self.src.write_bytes(image([chunk(0xCAC3, 3)], crc=1))
        with self.assertRaises(ValueError):
            convert(self.src, self.dst)
        self.assertFalse(self.dst.exists())
        self.assertEqual(list(self.root.glob(".galwear-*")), [])

    def test_limit_cleanup(self):
        with self.assertRaises(ValueError):
            convert(self.src, self.dst, max_output=8)
        self.assertFalse(self.dst.exists())
        self.assertEqual(list(self.root.glob(".galwear-*")), [])
