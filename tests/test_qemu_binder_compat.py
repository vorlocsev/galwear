import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_qemu_binder_compat as p

class BinderCompat(unittest.TestCase):
    def test_console_requires_exact_order_and_no_early_heartbeat(self):
        lines=[p.EXPECTED.rstrip(b"\n"),*p.MARKERS,p.HEARTBEAT_PREFIX+b"00000001"]
        report=p.inspect_console(b"\n".join(lines))
        self.assertTrue(report["binder_roundtrip_reported"])
        self.assertFalse(report["original_android_runtime_tested"])
        self.assertFalse(report["safe_to_flash"])
        for bad in (lines[:-2],lines[:2]+lines[3:],lines[:2]+[lines[-1]]+lines[2:],lines[:3]+[lines[2]]+lines[3:]):
            with self.assertRaises(ValueError):
                p.inspect_console(b"\n".join(bad))

if __name__=="__main__":
    unittest.main()
