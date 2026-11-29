from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_selinux_intake as p

class PolicyIntake(unittest.TestCase):
    def test_version_and_matching_mapping_are_metadata_only(self):
        def part(name,path,extra):
            return {"status":"ORIGINAL_PARTITION_POLICY_METADATA_ONLY","roots":{"/etc/selinux":{"members":{path:{
                "status":"ORIGINAL_METADATA_ONLY","sha256":"a"*64,**extra}}}}}
        parts={"system":part("system","/system/etc/selinux/mapping/202404.cil",{"cil_text_observed":True}),
               "vendor":part("vendor","/etc/selinux/plat_sepolicy_vers.txt",{"policy_version":"202404"})}
        r=p.summarize(parts,"source","factory")
        self.assertEqual(r["vendor_policy_versions"],["202404"])
        self.assertEqual(r["matching_platform_mapping"]["partition"],"system")
        self.assertFalse(r["mapping_selected_for_boot"])
        self.assertFalse(r["policy_loaded"])
        self.assertFalse(r["safe_to_flash"])
        parts["odm"]=part("odm","/etc/selinux/plat_sepolicy_vers.txt",{"policy_version":"34.0"})
        self.assertIsNone(p.summarize(parts,"source","factory")["matching_platform_mapping"])

    def test_incomplete_or_ambiguous_mapping_fails_closed(self):
        def part(path,extra,status="ORIGINAL_PARTITION_POLICY_METADATA_ONLY"):
            return {"status":status,"roots":{"/etc/selinux":{"members":{path:{
                "status":"ORIGINAL_METADATA_ONLY","sha256":"a"*64,**extra}}}}}
        vendor=part("/etc/selinux/plat_sepolicy_vers.txt",{"policy_version":"202404"})
        system=part("/etc/selinux/mapping/202404.cil",{"cil_text_observed":True})
        parts={"vendor":vendor,"system":system}
        self.assertIsNotNone(p.summarize(parts,"source","factory")["matching_platform_mapping"])
        parts["system_b"]=part("/etc/selinux/mapping/202404.cil",{"cil_text_observed":True})
        r=p.summarize(parts,"source","factory")
        self.assertIsNone(r["matching_platform_mapping"])
        self.assertEqual(len(r["platform_mapping_candidates"]),2)
        parts["system_b"]["status"]="REVIEW_REQUIRED"
        r=p.summarize(parts,"source","factory")
        self.assertIsNone(r["matching_platform_mapping"])
        self.assertEqual(r["incomplete_policy_partitions"],["system_b"])
        del parts["system_b"]
        system["roots"]["/etc/selinux"]["members"]["/etc/selinux/mapping/202404.cil"]["cil_text_observed"]=False
        self.assertIsNone(p.summarize(parts,"source","factory")["matching_platform_mapping"])
        vendor["status"]="REVIEW_REQUIRED"
        self.assertEqual(p.summarize(parts,"source","factory")["vendor_policy_versions"],[])

    def test_same_partition_inode_alias_not_ambiguous(self):
        def row(inode):
            return {"status":"ORIGINAL_METADATA_ONLY","sha256":"a"*64,
                    "cil_text_observed":True,"entry":{"inode":inode}}
        status="ORIGINAL_PARTITION_POLICY_METADATA_ONLY"
        a="/etc/selinux/mapping/202404.cil"
        b="/system/etc/selinux/mapping/202404.cil"
        parts={"system":{"status":status,"roots":{"a":{"members":{a:row(948)}},
                 "b":{"members":{b:row(948)}}}},
               "vendor":{"status":status,"roots":{"a":{"members":{
                   "/etc/selinux/plat_sepolicy_vers.txt":{"status":"ORIGINAL_METADATA_ONLY",
                   "sha256":"b"*64,"policy_version":"202404"}}}}}}
        r=p.summarize(parts,"source","factory")
        self.assertEqual(len(r["platform_mapping_candidates"]),1)
        self.assertEqual(r["matching_platform_mapping"]["aliases"],[a,b])
        parts["system"]["roots"]["b"]["members"][b]=row(949)
        self.assertIsNone(p.summarize(parts,"source","factory")["matching_platform_mapping"])

    def test_empty_optional_text_verified_not_a_mapping(self):
        from types import SimpleNamespace
        listing={"status":"DIRECTORY_OBSERVED","entries":{
            "29.0.cil":{"type":"regular","inode":12,"bytes":0}}}
        with patch.object(p,"list_directory",side_effect=[listing,
                {"status":"NOT_FOUND","entries":{}}]),patch.object(p,"ext4_member") as read,\
                patch.object(p,"command",return_value=SimpleNamespace(
                    stdout="Inode: 12 Type: regular Size: 0",stderr="")) as stat:
            r=p.observe(("tool","img","scratch"),"/etc/selinux")
        read.assert_not_called()
        stat.assert_called_once()
        self.assertEqual(r["members"]["/etc/selinux/29.0.cil"]["status"],"ORIGINAL_EMPTY_TEXT_ONLY")
        with patch.object(p,"command",return_value=SimpleNamespace(
                stdout="Inode: 13 Type: regular Size: 0",stderr="")):
            with self.assertRaises(ValueError):
                p.verify_empty("tool","img","/etc/selinux/29.0.cil",{"inode":12})

    def test_original_precompiled_partition_ids(self):
        def row(inode,**extra):
            return {"status":"ORIGINAL_METADATA_ONLY","sha256":"a"*64,
                    "entry":{"type":"regular","inode":inode},**extra}
        def part(members):
            return {"status":"ORIGINAL_PARTITION_POLICY_METADATA_ONLY",
                    "roots":{"/etc/selinux":{"members":{
                        "/etc/selinux/"+k:v for k,v in members.items()}}}}
        vendor={"precompiled_sepolicy":row(1,binary_policy_version=30)}
        parts={}
        for i,(name,stem) in enumerate((("system","plat"),("system_ext","system_ext"),("product","product")),2):
            suffix=stem+"_sepolicy_and_mapping.sha256"
            parts[name]=part({suffix:row(i,declared_sha256="b"*64)})
            vendor["precompiled_sepolicy."+suffix]=row(i,declared_sha256="b"*64)
        parts["vendor"]=part(vendor)
        result=p.bind_precompiled(parts)
        self.assertTrue(result["partition_ids_matched"])
        self.assertFalse(result["policy_loaded"])
        self.assertFalse(result["safe_to_flash"])
        parts["vendor"]["roots"]["/etc/selinux"]["members"]["/etc/selinux/precompiled_sepolicy.product_sepolicy_and_mapping.sha256"]["declared_sha256"]="c"*64
        self.assertFalse(p.bind_precompiled(parts)["partition_ids_matched"])
        parts["odm"]=part({})
        self.assertEqual(p.bind_precompiled(parts)["status"],"REVIEW_REQUIRED")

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
