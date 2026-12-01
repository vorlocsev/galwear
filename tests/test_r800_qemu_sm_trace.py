import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_qemu_sm_trace as m

class TraceTests(unittest.TestCase):
    def fixture(self):
        return [b"r800-sm-domain: observation mask=59 diagnostic-only uid=1000",
                b"r800-sm-original: fork=PASS direct-pt-interp=1",
                b"galwear-sm-syscall: enter seq=1 pid=32 nr=322 pc=00012345 a0=ffffff9c a1=00000001 a2=00000000 path=/system/etc/test",
                b"galwear-sm-syscall: exit seq=1 pid=32 ret=-2",
                b"galwear-sm-syscall: enter seq=2 pid=32 nr=268 pc=00054321 a0=00000020 a1=00000020 a2=00000006 path=-",
                b"galwear-sm-syscall: exit seq=2 pid=32 ret=0",
                b"r800-sm-original: child=signal code=6"]

    def test_trace_and_failures(self):
        report=m.inspect(b"\n".join(self.fixture()),{322:"openat",268:"tgkill"})
        self.assertEqual(report["syscall_count"],2)
        self.assertEqual(report["failed_syscalls_tail"][0]["errno"],"ENOENT")
        self.assertEqual(report["failed_syscalls_tail"][0]["path"],"/system/etc/test")
        self.assertEqual(report["self_abort_signal_requests"][0]["name"],"tgkill")
        self.assertFalse(report["safe_to_flash"])

    def test_rt_tgsigqueueinfo_abort(self):
        rows=self.fixture()
        rows[4]=rows[4].replace(b"nr=268",b"nr=363")
        report=m.inspect(b"\n".join(rows),{322:"openat",363:"rt_tgsigqueueinfo"})
        self.assertEqual(report["self_abort_signal_requests"][0]["name"],"rt_tgsigqueueinfo")

    def test_capture_context_manager_ioctl(self):
        rows=self.fixture()
        rows[2]=rows[2].replace(b"nr=322",b"nr=54").replace(b"a1=00000001",b"a1=4018620d")
        rows[3]=rows[3].replace(b"ret=-2",b"ret=0")
        report=m.inspect(b"\n".join(rows),{54:"ioctl",268:"tgkill"})
        self.assertEqual(len(report["binder_context_manager_ioctls"]),1)
        self.assertEqual(report["binder_context_manager_ioctls"][0]["return"],0)

    def test_invalid_trace(self):
        rows=self.fixture()
        for bad in (rows[:2]+rows[3:],rows[:3]+[rows[3].replace(b"pid=32",b"pid=33")]+rows[4:],
                    rows[:4]+[rows[3]]+rows[4:],rows[:2]+[m.CAP]+rows[2:],
                    rows[:-1],rows[:2]+rows[-1:]+rows[2:-1]):
            with self.assertRaises(ValueError):
                m.inspect(b"\n".join(bad),{})

    def test_source_instrumentation_exact_anchors(self):
        raw=(m.INCLUDES+"static void invoke_syscall(struct pt_regs *regs)\n{\n"+m.ENTRY+
             "\n\t\tret = 0;\n\t}\n"+m.RETURN+"\n}\n").encode()
        patched=m.instrument(raw)
        self.assertIn(b"galwear_sm_trace_enter(regs, scno)",patched)
        self.assertIn(b"ret=%ld",patched)
        self.assertIn(b"strcmp(current->comm, \"servicemanager\")",patched)
        for bad in (raw.replace(m.RETURN.encode(),b""),patched,raw+raw):
            with self.assertRaises(ValueError):
                m.instrument(bad)

if __name__=="__main__":
    unittest.main()
