import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_disk_policy as m

class DiskPolicyTests(unittest.TestCase):
    def test_exact_effective_labels_and_domain(self):
        labels={"/system/bin/servicemanager":"u:object_r:servicemanager_exec:s0",
                m.SERVICE_CONTEXTS:"u:object_r:service_contexts_file:s0"}
        denial=b'audit: type=1400 audit(0.232:9): avc: denied { getattr } for pid=1 comm="init" name="plat_service_contexts" dev="vda" ino=35 scontext=u:r:init:s0 tcontext=u:object_r:service_contexts_file:s0 tclass=file permissive=0'
        lines=[b"r800-sm-diag-disk: payload=vda diagnostic=vdb ro=1 nosuid=0 nodev=1 exec=1",m.MOUNT,b"r800-wear51-transition: tmpfs-dev=ready",b"r800-sm-prereq: observation-complete",
               denial,m.PREFIX+b" checked=1 denied=1 domain=init enforcing=1",
               m.SM_PASS,m.HEARTBEAT_PREFIX+b"00000001"]
        report=m.inspect_disk_labels(b"\n".join(lines),labels,nosuid=False)
        self.assertTrue(report["guest_selinux_labels_verified"])
        self.assertFalse(report["original_executable_launched"])
        self.assertFalse(report["service_manager_started"])
        blocked=m.inspect_disk_labels(b"\n".join(lines[:6]+[b"r800-sm-domain: FAIL exit=60"]+lines[7:]),labels,nosuid=False)
        self.assertFalse(blocked["guest_selinux_labels_verified"])
        self.assertTrue(blocked["init_service_contexts_denial_verified"])
        for bad in (lines[1:],lines[:4]+lines[5:],lines[:5]+[lines[5]]+lines[5:],
                    lines[:5]+[lines[-1]]+lines[5:7],lines[:4]+[denial.replace(b"permissive=0",b"permissive=1")]+lines[5:],
                    [lines[0].replace(b"diagnostic=vdb",b"diagnostic=vda")]+lines[1:]):
            with self.assertRaises(ValueError):
                m.inspect_disk_labels(b"\n".join(bad),labels,nosuid=False)

    def test_nosuid_negative_control(self):
        labels={"/system/bin/servicemanager":"u:object_r:servicemanager_exec:s0",
                m.SERVICE_CONTEXTS:"u:object_r:service_contexts_file:s0"}
        denial=b'audit: type=1400 audit(0.332:9): avc: denied { getattr } for pid=1 comm="init" name="plat_service_contexts" dev="vdb" ino=35 scontext=u:r:init:s0 tcontext=u:object_r:service_contexts_file:s0 tclass=file permissive=0'
        transition=b'audit: type=1400 audit(0.336:10): avc: denied { nosuid_transition } for pid=30 comm="init" scontext=u:r:init:s0 tcontext=u:r:servicemanager:s0 tclass=process2 permissive=0'
        lines=[b"r800-sm-diag-disk: payload=vdb diagnostic=vda ro=1 nosuid=1 nodev=1 exec=1",m.MOUNT,
               b"r800-wear51-transition: tmpfs-dev=ready",b"r800-sm-prereq: observation-complete",
               denial,m.PREFIX+b" checked=1 denied=1 domain=init enforcing=1",
               transition,b"r800-sm-domain: FAIL exit=63",m.HEARTBEAT_PREFIX+b"00000001"]
        report=m.inspect_disk_labels(b"\n".join(lines),labels)
        self.assertTrue(report["nosuid_transition_denial_verified"])
        self.assertFalse(report["diagnostic_servicemanager_domain_verified"])
        without=m.inspect_disk_labels(b"\n".join(lines[:6]+lines[7:]),labels)
        self.assertFalse(without["nosuid_transition_denial_verified"])
        with self.assertRaises(ValueError):
            m.inspect_disk_labels(b"\n".join(lines[:6]+[m.SM_PASS]+lines[8:]),labels)
        with self.assertRaises(ValueError):
            m.inspect_disk_labels(b"\n".join([lines[0].replace(b"nosuid=1",b"nosuid=0")]+lines[1:]),labels,nosuid=False)

    def test_real_private_diagnostic_disk(self):
        import os
        import shutil
        import tempfile
        from r800_wear51_sm_diagnostic_disk import build,verify_disk
        if not all(shutil.which(x) for x in ("mke2fs","debugfs","e2fsck","dumpe2fs")):
            if os.environ.get("GALWEAR_REQUIRE_EXT4_TEST")=="1":
                self.fail("Required ext4 tools unavailable")
            self.skipTest("Ext4 tools unavailable")
        raw=b"diagnostic fixture"
        labels={"/system/bin":"u:object_r:system_file:s0",
                "/system/bin/servicemanager":"u:object_r:servicemanager_exec:s0"}
        with tempfile.TemporaryDirectory() as tmp:
            image,report=build(Path(tmp)/"diag",raw,m.sha(raw),labels)
            self.assertTrue(report["offline_label_readback_verified"])
            self.assertFalse(report["original_service_manager_included"])
            verify_disk(image,report["image_sha256"])
            with self.assertRaises(ValueError):
                verify_disk(image,"0"*64)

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
