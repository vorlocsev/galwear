import struct
import unittest
from elf_abi import inspect_header

def header(cls, machine, encoding=1):
    ident = b"\x7fELF" + bytes([cls, encoding, 1]) + bytes(9)
    fmt = ("<" if encoding == 1 else ">") + ("HHIIIIIHHHHHH" if cls == 1 else "HHIQQQIHHHHHH")
    return ident + struct.pack(fmt, 3, machine, 1, 0, 0, 0, 0, 16 + struct.calcsize(fmt), 0, 0, 0, 0, 0)

class ElfTests(unittest.TestCase):
    def test_arm32(self):
        self.assertEqual(inspect_header(header(1, 40))["abi"], "arm32")

    def test_arm64(self):
        self.assertEqual(inspect_header(header(2, 183))["abi"], "arm64")

    def test_other(self):
        for cls, machine, encoding in [(2, 62, 1), (1, 183, 1), (1, 40, 2)]:
            self.assertEqual(inspect_header(header(cls, machine, encoding))["abi"], "other")

    def test_invalid(self):
        for data in (b"", header(2, 183)[:-1], header(1, 40)[:4] + bytes(48)):
            with self.assertRaises(ValueError):
                inspect_header(data)

    def test_no_runtime_claim(self):
        self.assertFalse(inspect_header(header(2, 183))["runtime_compatibility_verified"])
