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
        sources={"system":("tool","img","scratch")}
        graph={"objects":{m.ROOT:{"bytes":42}},"edges":[],"counts":{},"review":{}}
        with patch.object(m,"locate",return_value=(5,42)),patch.object(m,"dependency_audit",return_value=graph) as dep,patch.object(m,"config_evidence",return_value={"status":"ORIGINAL_METADATA_ONLY","expected_entrypoint":True}):
            r=m.audit(sources)
            self.assertEqual(r["status"],"ORIGINAL_SERVICE_MANAGER_STATIC_CANDIDATES_ONLY")
            dep.assert_called_once_with(sources,roots=(m.ROOT,))
            for key in ("service_manager_started","context_manager_registered","namespace_resolution_verified","selinux_policy_loaded","service_lookup_verified","safe_to_flash"):
                self.assertFalse(r[key])
            graph["edges"].append({"eligible_candidates":[]})
            self.assertEqual(m.audit(sources)["status"],"REVIEW_REQUIRED")

if __name__=="__main__":
    unittest.main()
