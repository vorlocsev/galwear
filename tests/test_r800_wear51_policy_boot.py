from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_policy_boot as p

class PolicyBoot(unittest.TestCase):
    def test_hash_and_binding_required_before_launch(self):
        raw=struct.pack("<II",0xf97cff8c,8)+b"SE Linux"+struct.pack("<IIII",30,1,8,7)
        inv={"source_sha":"s","factory_sha256":"f","safe_to_flash":False,
             "incomplete_policy_partitions":[],"precompiled_binding":{
             "status":"ORIGINAL_PRECOMPILED_PARTITION_IDS_MATCH_ONLY","partition_ids_matched":True,
             "partition_ids":{k:{"matched":True} for k in ("system","system_ext","product")},
             "original_policy":{"sha256":p.sha(raw)}}}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"original-policy").write_bytes(raw)
            self.assertEqual(p.verified_blob(inv,root),raw)
            (root/"original-policy").write_bytes(raw+b"x")
            with patch.object(p,"observe_boot") as boot:
                r=p.experiment(inv,root,root)
                boot.assert_not_called()
                self.assertFalse(r["policy_loaded"])
                self.assertFalse(r["safe_to_flash"])
            (root/"original-policy").write_bytes(raw)
            inv["precompiled_binding"]["partition_ids"]["product"]["matched"]=False
            with self.assertRaises(ValueError):
                p.verified_blob(inv,root)

    def test_kernel_audit_separate_from_live_gate(self):
        startup=b"Run /init as init process\n"+p.EXPECTED.rstrip(b"\n")+b"\n"
        load=b"audit: type=1403 audit(0.280:2): auid=4294967295 ses=4294967295 lsm=selinux res=1\n"
        denial=(b'audit: type=1400 audit(0.288:3): avc:  denied " {" write" } for " '
                b'pid=1 comm="init" path="/dev/console" dev="rootfs" ino=1035 '
                b'scontext=u:r:kernel:s0 tcontext=u:object_r:rootfs:s0 tclass=chr_file permissive=0\n')
        positive=p.inspect_kernel_policy_audit(startup+load+denial)
        self.assertTrue(positive["kernel_policy_load_audit_observed"])
        self.assertTrue(positive["kernel_enforcing_console_denial_observed"])
        self.assertTrue(positive["postload_console_blocked"])
        for bad in (load+startup+denial,startup+load+load+denial,
                    startup+load.replace(b"res=1",b"res=0")+denial):
            self.assertFalse(p.inspect_kernel_policy_audit(bad)["kernel_policy_load_audit_observed"])
        for bad in (startup+load+denial.replace(b"permissive=0",b"permissive=1"),
                    startup+load+denial.replace(b"pid=1 ",b"pid=2 "),
                    startup+denial+load,startup+load+denial.replace(b"/dev/console",b"/dev/null")):
            self.assertFalse(p.inspect_kernel_policy_audit(bad)["kernel_enforcing_console_denial_observed"])
        self.assertFalse(p.inspect_kernel_policy_audit(startup+load+denial+p.HEARTBEAT_PREFIX+b"00000001\n")["postload_console_blocked"])
        with self.assertRaises(ValueError):
            p.inspect_kernel_policy_audit(startup+load+denial+b"Kernel panic\n")

    def test_devtmpfs_marker_requires_preload_sequence(self):
        startup=p.EXPECTED.rstrip(b"\n")+b"\n"
        marker=p.CONSOLE_MARKER+b"\n"
        self.assertTrue(p.inspect_devtmpfs_console(startup+marker)["devtmpfs_console_reopened_reported"])
        for bad in (startup,marker+startup,startup+marker+marker,
                    startup+marker.replace(b"ready",b"failed"),
                    startup+b"r800-stock-policy: load=PASS enforce=1\n"+marker,
                    startup+b"audit: type=1403 audit(1.0:1): lsm=selinux res=1\n"+marker):
            with self.assertRaises(ValueError):
                p.inspect_devtmpfs_console(bad)

if __name__=="__main__":
    unittest.main()
