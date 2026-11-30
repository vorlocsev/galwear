import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_disk_policy as m

class DiskPolicyTests(unittest.TestCase):
    def test_exact_effective_labels(self):
        labels={"/system/bin/servicemanager":"u:object_r:servicemanager_exec:s0"}
        lines=[m.MOUNT,b"r800-wear51-transition: tmpfs-dev=ready",b"r800-sm-prereq: observation-complete",
               m.PREFIX+b" path=/system/bin/servicemanager context=u:object_r:servicemanager_exec:s0",
               m.PREFIX+b" PASS count=1 domain=init enforcing=1",m.HEARTBEAT_PREFIX+b"00000001"]
        self.assertTrue(m.inspect_disk_labels(b"\n".join(lines),labels)["guest_selinux_labels_verified"])
        for bad in (lines[:3]+lines[4:],lines[:4]+[lines[3]]+lines[4:],
                    lines[:3]+[lines[-1]]+lines[3:5],lines[:3]+[lines[3].replace(b"servicemanager_exec",b"system_file")]+lines[4:]):
            with self.assertRaises(ValueError):
                m.inspect_disk_labels(b"\n".join(bad),labels)

    def test_plan_rejects_conflicting_sources(self):
        path="/system/bin/servicemanager"
        report={"platform_labels":{path:"u:object_r:servicemanager_exec:s0"},
                "original_apex_labels":{},"platform_label_count":1,"apex_label_count":0}
        self.assertEqual(len(m.label_plan(report)),1)
        report["original_apex_labels"][path]={"context":"u:object_r:system_file:s0"}
        report["apex_label_count"]=1
        with self.assertRaises(ValueError):
            m.label_plan(report)

if __name__=="__main__":
    unittest.main()
