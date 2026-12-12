import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_early_init as e


class EarlyInitTests(unittest.TestCase):
    def test_lexical_blocks_not_execution(self):
        raw=b"# comment\non early-init\n    mkdir /dev/example\n    start ueventd\non init\n    start other\n"
        result=e.early_init_lexical(raw)
        self.assertEqual([x["command"] for x in result["blocks"][0]["commands"]],["mkdir","start"])
        self.assertFalse(result["action_execution_mapping_verified"])
        self.assertFalse(result["safe_to_flash"])
        with self.assertRaises(ValueError):
            e.early_init_lexical(b"on init\n    start other\n")

    def test_only_exact_enforcing_vendor_rootfs_context_denials(self):
        line=b'avc: denied " {" read" } for " name="plat_file_contexts" scontext=u:r:vendor_init:s0 tcontext=u:object_r:rootfs:s0 tclass=file permissive=0'
        self.assertEqual(e.vendor_context_denials([line,line]),{"plat_file_contexts":2})
        for bad in (line.replace(b"permissive=0",b"permissive=1"),
                    line.replace(b"vendor_init",b"init"),
                    line.replace(b"plat_file_contexts",b"other")):
            self.assertEqual(e.vendor_context_denials([bad]),{})
