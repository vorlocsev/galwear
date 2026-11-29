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
    def test_fixed_tool_header(self):
        args=p.arguments()
        self.assertNotIn("--zygote",args)
        self.assertEqual(args[-1],"GalwearProbe")
        self.assertIn("BOOTCLASSPATH="+args[2].split(":",1)[1],p.header())

if __name__=="__main__":
    unittest.main()
