import gzip
import struct
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_boot_ramdisk as boot


def entry(name,body=b"",mode=0o100644):
    name=name.encode()+b"\0"
    fields=[1,mode,0,0,1,0,len(body),0,0,0,0,len(name),0]
    raw=b"070701"+b"".join(("%08x"%x).encode() for x in fields)+name
    raw+=b"\0"*((-len(raw))%4)+body
    return raw+b"\0"*((-len(raw))%4)


def image(version,ramdisk):
    page=2048 if version<=2 else 4096
    raw=bytearray(page*2)
    raw[:8]=b"ANDROID!"
    struct.pack_into("<I",raw,40,version)
    struct.pack_into("<I",raw,8,7)
    if version<=2:
        struct.pack_into("<I",raw,36,page)
        struct.pack_into("<I",raw,16,len(ramdisk))
        if version:
            struct.pack_into("<I",raw,1644,(0,1648,1660)[version])
    else:
        struct.pack_into("<I",raw,12,len(ramdisk))
        struct.pack_into("<I",raw,20,(1580,1584)[version-3])
    return bytes(raw)+ramdisk


class BootRamdiskTests(unittest.TestCase):
    def test_header_versions(self):
        for version in range(5):
            raw=image(version,b"fixture")
            row,body=boot.boot_ramdisk(raw)
            self.assertEqual(row["header_version"],version)
            self.assertEqual(body,b"fixture")
            with self.assertRaises(ValueError):
                boot.boot_ramdisk(raw[:-1])

    def test_exact_root_regular_member(self):
        payload=b"on init\n    export PATH /system/bin\n"
        raw=entry("./init.environ.rc",payload)+entry("TRAILER!!!")
        kind,decoded=boot.decompress(gzip.compress(raw))
        self.assertEqual(kind,"gzip")
        report,selected=boot.inspect_newc(decoded)
        self.assertEqual(selected,payload)
        self.assertEqual(report["root_import_kind"],"REGULAR_SINGLE_LINK")
        report,selected=boot.inspect_newc(entry("init.environ.rc",b"/other",0o120777)+entry("TRAILER!!!"))
        self.assertIsNone(selected)
        self.assertEqual(report["root_import_kind"],"UNSUPPORTED_INODE")

    def test_reject_ambiguous_or_malformed_archive(self):
        trailer=entry("TRAILER!!!")
        for raw in (entry("../init.environ.rc",b"x")+trailer,
                    entry("init.environ.rc",b"x")+entry("./init.environ.rc",b"y")+trailer,
                    trailer+b"garbage",entry("file",b"x"),trailer[:-1]):
            with self.assertRaises(ValueError):
                boot.inspect_newc(raw)
    def test_absence_is_distinct_from_unsupported(self):
        report,selected=boot.inspect_newc(entry("other",b"x")+entry("TRAILER!!!"))
        self.assertEqual(report["root_import_kind"],"ABSENT")
        self.assertIsNone(selected)
        with self.assertRaises(ValueError):
            boot.decompress(b"unknown")


    def test_header_hardware_is_literal_not_effective(self):
        for version in (2,4):
            raw=bytearray(image(version,b"fixture"))
            offset=64 if version==2 else 44
            args=b"androidboot.hardware=fixture androidboot.serialno=private"
            raw[offset:offset+len(args)]=args
            self.assertEqual(boot.boot_hardware_hints(raw,version),[{"field":"cmdline","value":"fixture"}])
            raw[offset:offset+len(args)]=b"x"*len(args)
            self.assertEqual(boot.boot_hardware_hints(raw,version),[])
