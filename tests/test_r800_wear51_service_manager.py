from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_service_manager as m

class ServiceManagerIntake(unittest.TestCase):
    def test_exact_rc_entrypoint(self):
        raw=b"service servicemanager /system/bin/servicemanager\n    class core\n    user system\n"
        with patch.object(m,"ext4_member",return_value=raw):
            row=m.config_evidence(("tool","img","scratch"),m.CONFIGS[0])
            self.assertTrue(row["expected_entrypoint"])
            self.assertEqual(row["options"],["class core","user system"])
        with patch.object(m,"ext4_member",return_value=raw.replace(b"/system/bin/servicemanager",b"/system/bin/other")):
            self.assertFalse(m.config_evidence(("tool","img","scratch"),m.CONFIGS[0])["expected_entrypoint"])
        with self.assertRaises(ValueError):
            m.config_evidence(("tool","img","scratch"),"/data/unknown")
    def test_separate_static_graph_and_no_runtime_claim(self):
        sources={k:("tool",k,"scratch") for k in ("system","runtime","art")}
        info={"abi":"arm","elf_type":"ET_DYN","sha256":"a"*64}
        graph={"objects":{m.ROOT:{"bytes":42,"sha256":"a"*64}},"edges":[],"counts":{},"review":{}}
        with patch.object(m,"locate",return_value=(5,42)),patch.object(m,"ext4_member",return_value=b"x"*42),patch.object(m,"classify",return_value=info),patch.object(m,"mapping_inventory",return_value={"status":"DIRECTORY_OBSERVED"}),patch.object(m,"dependency_audit",return_value=graph) as dep,patch.object(m,"config_evidence",return_value={"status":"ORIGINAL_METADATA_ONLY","expected_entrypoint":True}):
            r=m.audit(sources)
            self.assertEqual(r["status"],"ORIGINAL_SERVICE_MANAGER_STATIC_CANDIDATES_ONLY")
            dep.assert_called_once_with(sources,roots=(m.ROOT,))
            for key in ("service_manager_started","context_manager_registered","namespace_resolution_verified","selinux_policy_loaded","service_lookup_verified","safe_to_flash"):
                self.assertFalse(r[key])
            dep.reset_mock()
            incomplete=m.audit({"system":sources["system"]})
            self.assertEqual(incomplete["missing_required_sources"],["art","runtime"])
            self.assertEqual(incomplete["original_elf"],info)
            dep.assert_not_called()
            graph["edges"].append({"eligible_candidates":[]})
            self.assertEqual(m.audit(sources)["status"],"REVIEW_REQUIRED")

    def test_mapping_inventory_does_not_infer_policy_version(self):
        with patch.object(m,"list_directory",return_value={"status":"DIRECTORY_OBSERVED","entries":{
                "202404.cil":{"type":"regular"},"35.0.cil":{"type":"symlink"},
                "notes":{"type":"regular"}}}):
            r=m.mapping_inventory(("tool","img","scratch"))
        self.assertEqual(r["regular_cil_names"],["202404.cil"])
        self.assertFalse(r["mapping_selected"])
        self.assertFalse(r["vendor_policy_version_verified"])

if __name__=="__main__":
    unittest.main()
