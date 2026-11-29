from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_system as p

class SmSystem(unittest.TestCase):
    def test_exact_negative_control_and_positive_ping(self):
        rows=[p.EXPECTED.rstrip(b"\n"),p.SETUP,p.CONTROL,p.BEGIN,
              b"r800-sm: postlaunch ping=0",p.ALIVE,p.STOP,p.DONE,
              p.HEARTBEAT_PREFIX+b"00000001",p.HEARTBEAT_PREFIX+b"00000002"]
        def report(r):
            return p.inspect_console(b"\n".join(r))
        good=report(rows)
        self.assertTrue(good["context_manager_registered"])
        self.assertTrue(good["binder_ping_verified"])
        self.assertFalse(good["selinux_policy_loaded"])
        self.assertFalse(good["service_lookup_verified"])
        self.assertFalse(good["safe_to_flash"])
        for bad in (rows[:2]+rows[3:],rows[:4]+[b"r800-sm: postlaunch ping=1"]+rows[5:],
                    rows[:5]+[b"r800-sm: child signal=6"]+rows[7:],rows[:-1],
                    rows[:4]+[b"r800-sm: postlaunch ping=0"]+rows[4:]):
            self.assertFalse(report(bad)["context_manager_registered"])
        failed=report(rows[:4]+[b"r800-sm: child signal=6"]+rows[7:])
        self.assertTrue(failed["original_process_attempted"])
        self.assertEqual(failed["child_outcome"],[("signal",6)])

if __name__=="__main__":
    unittest.main()
