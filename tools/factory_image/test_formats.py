import io
import struct
import unittest
from formats import classify, probe

class FormatTests(unittest.TestCase):
    def test_signatures(self):
        for offset, magic, expected in [
            (0, 0xED26FF3A, "android_sparse"),
            (4096, 0x616C4467, "android_super_candidate"),
            (8192, 0x616C4467, "android_super_candidate"),
            (1024, 0xE0F5E1E2, "erofs"),
        ]:
            with self.subTest(expected=expected, offset=offset):
                header = bytearray(offset + 4)
                struct.pack_into("<I", header, offset, magic)
                self.assertEqual(probe(io.BytesIO(header)), expected)

    def test_ext_family(self):
        header = bytearray(1082)
        header[1080:1082] = bytes.fromhex("53ef")
        self.assertEqual(classify(header), "ext4_family")

    def test_boot(self):
        self.assertEqual(classify(b"ANDROID!"), "android_boot")
        self.assertEqual(classify(b"VNDRBOOT"), "vendor_boot")

    def test_unknown(self):
        for data in (b"", b"ANDROID", b"VNDR", b"\x3a\xff\x26", bytes(8196)):
            self.assertEqual(classify(data), "unknown")
