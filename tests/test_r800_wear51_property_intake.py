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
        comments=m.property_text(b"# no product entries\n  # original license\n")
        self.assertEqual(comments["entries"],0)
        self.assertTrue(comments["comments_only"])
        for bad in (b"",b"x\0",b"foo wrong",b"   \n"):
            with self.assertRaises(ValueError):
                m.property_text(bad)

    def test_direct_candidates_are_not_namespace_selection(self):
        from unittest.mock import patch
        entry={"type":"regular","inode":5}
        with patch("r800_pixel_runtime_layout.list_directory",side_effect=[
                {"entries":{"libc.so":entry}},{"entries":{"libc.so":{"type":"symlink"}}}]), \
             patch.object(m,"ext4_member",return_value=b"fixture"), \
             patch.object(m,"classify",return_value={"abi":"arm","elf_type":"ET_DYN","soname":"libc.so"}):
            result=m.direct_dependencies(None,None,None,["libc.so","libmissing.so"])
        self.assertFalse(result["all_direct_regular_candidates_observed"])
        self.assertFalse(result["namespace_resolution_verified"])
        self.assertEqual(result["libraries"]["libc.so"]["/system/lib/bootstrap/libc.so"]["status"],
                         "ORIGINAL_ARM32_CANDIDATE_ONLY")
        self.assertEqual(result["libraries"]["libc.so"]["/system/lib/libc.so"]["status"],"REVIEW_REQUIRED")
        with self.assertRaises(ValueError):
            m.direct_dependencies(None,None,None,["../libc.so"])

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
        prod=parts["product_a"]["roots"]["/etc/selinux"]["members"]["/etc/selinux/product_property_contexts"]
        prod["property_text"]=m.property_text(b"# original comment only\n")
        good=m.summarize(policy,init,"s","f")
        self.assertEqual(good["status"],"ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY")
        self.assertEqual(good["comment_only_partitions"],["product"])
        self.assertEqual(good["active_property_context_entries"],3)
        platform=parts["system_a"]["roots"]["/etc/selinux"]["members"]["/etc/selinux/plat_property_contexts"]
        platform["property_text"]=m.property_text(b"# no platform rules\n")
        self.assertEqual(m.summarize(policy,init,"s","f")["status"],"REVIEW_REQUIRED")
        platform["property_text"]={"entries":1}
        parts.pop("vendor_a")
        self.assertEqual(m.summarize(policy,init,"s","f")["status"],"REVIEW_REQUIRED")

if __name__=="__main__":
    unittest.main()
