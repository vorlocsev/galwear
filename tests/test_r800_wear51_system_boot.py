import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_system_boot as p

class SystemBoot(unittest.TestCase):
    def test_exact_java_marker_and_child_status(self):
        lines=[p.EXPECTED.rstrip(b"\n"),p.SETUP,p.BEGIN,p.MARKER.encode(),
               b"r800-wear51-system: child exit=0",p.HEARTBEAT_PREFIX+b"00000001",
               p.HEARTBEAT_PREFIX+b"00000002"]
        def report(rows):
            return p.inspect_console(b"\n".join(rows))
        self.assertTrue(report(lines)["java_code_executed"])
        for bad in (lines[:-1],lines[:3]+lines[4:],lines[:4]+[b"r800-wear51-system: child signal=6"]+lines[5:],
                    lines[:3]+[lines[3]]+lines[3:],lines[:3]+[b"Kernel panic"]+lines[3:]):
            self.assertFalse(report(bad)["java_code_executed"])
    def test_runtime_gate_rechecks_console_and_memory_profile(self):
        import hashlib
        from unittest.mock import patch
        raw=b"\n".join([p.EXPECTED.rstrip(b"\n"),p.SETUP,p.BEGIN,p.MARKER.encode(),
               b"r800-wear51-system: child exit=0",p.HEARTBEAT_PREFIX+b"00000001",
               p.HEARTBEAT_PREFIX+b"00000002"])
        row={**p.inspect_console(raw),"console_tail":raw.decode(),"console_bytes":len(raw),
             "console_sha256":hashlib.sha256(raw).hexdigest(),"platform":{"test":True},
             "ram_mib":p.RAM_MIB,"qemu_cpu":"cortex-a53","stop_reason":"two_heartbeats",
             "full_system_launched":True,"host_binder_used":False,
             **{k:"a"*64 for k in ("kernel_sha256","init_sha256","initrd_sha256")}}
        with patch.object(p,"inspect_platform",return_value={"test":True}):
            self.assertTrue(p.verify_runtime(row))
            self.assertFalse(p.verify_runtime(dict(row,console_sha256="b"*64)))
            self.assertFalse(p.verify_runtime(dict(row,child_exit=1)))
            self.assertFalse(p.verify_runtime(dict(row,host_binder_used=True)))
            self.assertFalse(p.verify_runtime(row,p.COMPARISON_RAM_MIB))
            self.assertTrue(p.verify_runtime(dict(row,ram_mib=p.COMPARISON_RAM_MIB),p.COMPARISON_RAM_MIB))

    def test_fixed_tool_header(self):
        args=p.arguments()
        self.assertNotIn("--zygote",args)
        self.assertEqual(args[-1],"GalwearProbe")
        self.assertIn("BOOTCLASSPATH="+args[2].split(":",1)[1],p.header())

if __name__=="__main__":
    unittest.main()
