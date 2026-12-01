import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_property_intake as m

class TestPropertyIntake(unittest.TestCase):
    def test_text_metadata_not_parser_acceptance(self):
        raw=b"# original fixture\nro.foo u:object_r:foo_prop:s0 exact string\nfoo. u:object_r:foo_prop:s0 prefix\n"
        row=m.property_text(raw)
        self.assertEqual(row["entries"],2)
        self.assertEqual(row["explicit_exact_entries"],1)
        self.assertEqual(row["explicit_prefix_entries"],1)
        self.assertFalse(row["android_parser_verified"])
        for bad in (b"",b"x\0",b"foo wrong",b"# empty"):
            with self.assertRaises(ValueError):
                m.property_text(bad)

    def test_split_inventory_and_provenance(self):
        parts={}
        for part,name in m.CONTEXT_NAMES.items():
            if part=="odm":
                continue
            path="/etc/selinux/"+name
            row={"status":"ORIGINAL_METADATA_ONLY","entry":{"type":"regular","inode":7},
                 "sha256":"a"*64,"bytes":42,"property_text":{"entries":1}}
            parts[part+"_a"]={"status":"ORIGINAL_PARTITION_POLICY_METADATA_ONLY",
                              "roots":{"/etc/selinux":{"members":{path:row}}}}
        policy={"source_sha":"s","factory_sha256":"f","partitions":parts,
                "precompiled_binding":{"partition_ids_matched":True}}
        init={"status":"ORIGINAL_INIT_ELF_STATIC_ONLY"}
        good=m.summarize(policy,init,"s","f")
        self.assertEqual(good["status"],"ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY")
        for key in ("android_init_started","property_area_initialized","property_service_ready_verified","safe_to_flash"):
            self.assertFalse(good[key])
        self.assertEqual(m.summarize(policy,init,"other","f")["status"],"REVIEW_REQUIRED")
        self.assertEqual(m.summarize(policy,{},"s","f")["status"],"REVIEW_REQUIRED")
        parts.pop("vendor_a")
        self.assertEqual(m.summarize(policy,init,"s","f")["status"],"REVIEW_REQUIRED")

if __name__=="__main__":
    unittest.main()
