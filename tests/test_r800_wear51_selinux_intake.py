from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_selinux_intake as p

class PolicyIntake(unittest.TestCase):
    def test_version_and_matching_mapping_are_metadata_only(self):
        def part(name,path,extra):
            return {"roots":{"/etc/selinux":{"members":{path:{
                "status":"ORIGINAL_METADATA_ONLY","sha256":"a"*64,**extra}}}}}
        parts={"system":part("system","/system/etc/selinux/mapping/202404.cil",{}),
               "vendor":part("vendor","/etc/selinux/plat_sepolicy_vers.txt",{"policy_version":"202404"})}
        r=p.summarize(parts,"source","factory")
        self.assertEqual(r["vendor_policy_versions"],["202404"])
        self.assertEqual(r["matching_platform_mapping"]["partition"],"system")
        self.assertFalse(r["mapping_selected_for_boot"])
        self.assertFalse(r["policy_loaded"])
        self.assertFalse(r["safe_to_flash"])
        parts["odm"]=part("odm","/etc/selinux/plat_sepolicy_vers.txt",{"policy_version":"34.0"})
        self.assertIsNone(p.summarize(parts,"source","factory")["matching_platform_mapping"])

    def test_does_not_follow_symlink_or_guess_version(self):
        with patch.object(p,"list_directory",side_effect=[
            {"status":"DIRECTORY_OBSERVED","entries":{"plat_sepolicy_vers.txt":{"type":"symlink"}}},
            {"status":"NOT_FOUND","entries":{}}]),patch.object(p,"ext4_member") as read:
            r=p.observe(("tool","img","scratch"),"/etc/selinux")
        read.assert_not_called()
        self.assertEqual(r["members"]["/etc/selinux/plat_sepolicy_vers.txt"]["status"],"REVIEW_REQUIRED")
        self.assertFalse(p.allowed("../x.cil"))
        self.assertFalse(p.allowed("x.apk"))

if __name__=="__main__":
    unittest.main()
