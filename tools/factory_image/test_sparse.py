import io
import struct
import unittest
import zlib
from sparse import decode

def chunk(kind, count, data=b""):
    return struct.pack("<2H2I", kind, 0, count, 12 + len(data)) + data

def image(chunks, blocks=3, crc=0):
    return struct.pack("<I4H4I", 0xED26FF3A, 1, 0, 28, 12, 4, blocks, len(chunks), crc) + b"".join(chunks)

class SparseTests(unittest.TestCase):
    def test_all_types(self):
        expected = b"abcdEFGH" + bytes(4)
        crc = zlib.crc32(expected)
        data = image([chunk(0xCAC1, 1, b"abcd"), chunk(0xCAC2, 1, b"EFGH"), chunk(0xCAC3, 1), chunk(0xCAC4, 0, struct.pack("<I", crc))], crc=crc)
        out = io.BytesIO()
        self.assertEqual(decode(io.BytesIO(data), out)["crc32"], crc)
        self.assertEqual(out.getvalue(), expected)

    def test_invalid(self):
        for data in [b"", image([chunk(0xCAC1, 3, b"abcd")]), image([chunk(0xCAC3, 4)]), image([chunk(0xCAC3, 3)], crc=1), image([chunk(0xCAC3, 3)]) + b"x", image([chunk(0xFFFF, 3)]), image([chunk(0xCAC3, 2)]), image([chunk(0xCAC4, 0, bytes.fromhex("01000000"))])]:
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    decode(io.BytesIO(data), io.BytesIO())

    def test_limit(self):
        with self.assertRaises(ValueError):
            decode(io.BytesIO(image([chunk(0xCAC3, 3)])), io.BytesIO(), max_output=8)
