from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_selinux_compile as p

class CompileIntake(unittest.TestCase):
    def test_select_rejects_distinct_inodes(self):
        def row(inode):
            return {"status":"ORIGINAL_METADATA_ONLY","cil_text_observed":True,
                    "entry":{"type":"regular","inode":inode},"bytes":3,"sha256":"a"*64}
        a="/etc/selinux"
        b="/system/etc/selinux"
        record={"partition":"system","status":"ORIGINAL_PARTITION_POLICY_METADATA_ONLY",
                "roots":{a:{"members":{a+"/plat_sepolicy.cil":row(1)}},
                         b:{"members":{b+"/plat_sepolicy.cil":row(1)}}}}
        self.assertEqual(p.select(record,"plat_sepolicy.cil")[0],a+"/plat_sepolicy.cil")
        record["roots"][b]["members"][b+"/plat_sepolicy.cil"]=row(2)
        with self.assertRaises(ValueError):
            p.select(record,"plat_sepolicy.cil")

    def test_incomplete_or_duplicate_never_runs_compiler(self):
        inv={"source_sha":"s","factory_sha256":"f","vendor_policy_versions":["202404"],
             "matching_platform_mapping":{"sha256":"a"*64},"incomplete_policy_partitions":[]}
        with tempfile.TemporaryDirectory() as tmp,patch.object(p.subprocess,"run") as run:
            root=Path(tmp)
            tool=root/"tool"
            tool.write_bytes(b"fixture")
            r=p.compile_selected(inv,[],root,tool)
            self.assertEqual(r["status"],"REVIEW_REQUIRED")
            self.assertFalse(r["policy_compiled"])
            self.assertFalse(r["safe_to_flash"])
            run.assert_not_called()

    def test_inventory_version_mismatch_is_not_compiled(self):
        inv={"source_sha":"s","factory_sha256":"f","vendor_policy_versions":["34.0"],
             "matching_platform_mapping":{"sha256":"a"*64},"incomplete_policy_partitions":[]}
        with patch.object(p.subprocess,"run") as run:
            self.assertFalse(p.compile_selected(inv,[],Path("/unused"),None)["policy_compiled"])
            run.assert_not_called()

if __name__=="__main__":
    unittest.main()
