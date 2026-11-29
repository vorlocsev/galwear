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
            r=list(r)
            if p.SETUP in r:
                r.insert(r.index(p.SETUP)+1,p.EVENT_LOOP)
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

    def test_interpreter_reads_exact_original_path(self):
        import struct
        path=b"/system/bin/bootstrap/linker\0"
        raw=bytearray(84+len(path))
        raw[:7]=b"\x7fELF\x01\x01\x01"
        struct.pack_into("<HH",raw,16,3,40)
        struct.pack_into("<I",raw,28,52)
        struct.pack_into("<HH",raw,42,32,1)
        struct.pack_into("<8I",raw,52,3,84,0,0,len(path),len(path),0,1)
        raw[84:]=path
        self.assertEqual(p.elf_interpreter(raw),path[:-1].decode())
        for bad in (raw[:-1],bytes(raw[:84])+b"/../"+bytes(raw[88:]),
                    bytes(raw[:84])+path[:-1]+b"x"):
            with self.assertRaises(ValueError):
                p.elf_interpreter(bad)

    def test_explicit_mode_cannot_pass_as_direct_exec(self):
        rows=[p.EXPECTED.rstrip(b"\n"),p.SETUP,p.CONTROL,p.MODE,p.BEGIN,
              b"r800-sm: postlaunch ping=0",p.ALIVE,p.STOP,p.DONE,
              p.HEARTBEAT_PREFIX+b"00000001",p.HEARTBEAT_PREFIX+b"00000002"]
        raw=b"\n".join(rows[:2]+[p.EVENT_LOOP]+rows[2:])
        self.assertFalse(p.inspect_console(raw)["binder_ping_verified"])
        self.assertTrue(p.inspect_console(raw,explicit=True)["binder_ping_verified"])
        failure=b"\n".join(rows[:2]+[p.EVENT_LOOP]+rows[2:3]+[p.BEGIN,p.ENOENT,b"r800-sm: child exit=127",p.DONE]+rows[-2:])
        result=p.inspect_console(failure)
        result["stop_reason"]="two_heartbeats"
        self.assertTrue(p.needs_explicit_linker(result,failure))
        self.assertFalse(p.needs_explicit_linker(result,failure.replace(p.ENOENT,b"other error")))

if __name__=="__main__":
    unittest.main()
