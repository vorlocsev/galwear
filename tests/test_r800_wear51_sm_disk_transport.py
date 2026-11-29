import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_disk_transport as m
from r800_qemu_user_init import EXPECTED,HEARTBEAT_PREFIX
from r800_qemu_virt_contract import REQUIRED,BLOCK_REQUIRED,PROPERTY_REQUIRED,FORBIDDEN,BLOCK_FORBIDDEN,PROPERTY_FORBIDDEN

class TransportTests(unittest.TestCase):
    def test_exact_transport_sequence(self):
        disks=[{"name":"sm_payload"}]
        lines=[EXPECTED.rstrip(b"\n"),b"r800-virt-disk: sm_payload serial=PASS block-ro=1 ext4-ro=1",
               b"r800-virt-disk: PASS count=1 policy=not-loaded android=not-started",
               *m.MARKERS,HEARTBEAT_PREFIX+b"00000001"]
        report=m.inspect_console(b"\n".join(lines),disks)
        self.assertTrue(report["guest_arm32_elf_headers_verified"])
        self.assertFalse(report["original_executable_launched"])
        for bad in (lines[:3]+lines[4:],lines[:3]+list(reversed(m.MARKERS))+lines[-1:],
                    lines[:3]+lines[-1:]+lines[3:5],lines[:5]+[m.MARKERS[0]]+lines[-1:]):
            with self.assertRaises(ValueError):
                m.inspect_console(b"\n".join(bad),disks)

    def test_strict_combined_profile(self):
        cfg={"status":"VIRT_CONFIG_STATIC_ONLY","profile":"compat-policy-block",
             "compiled_kernel_sha256":"a"*64,"safe_to_flash":False,
             "arm32_compat_configured":True,"virtio_block_profile":True,
             "required":list(REQUIRED+BLOCK_REQUIRED+PROPERTY_REQUIRED+("COMPAT",)),
             "disabled":list(tuple(x for x in FORBIDDEN if x!="NET")+BLOCK_FORBIDDEN+PROPERTY_FORBIDDEN)}
        m.verify_config(cfg,"a"*64)
        for changes in ({"profile":"block"},{"safe_to_flash":True},
                        {"required":[x for x in cfg["required"] if x!="COMPAT"]},
                        {"disabled":[x for x in cfg["disabled"] if x!="MMC"]}):
            with self.assertRaises(ValueError):
                m.verify_config({**cfg,**changes},"a"*64)

if __name__=="__main__":
    unittest.main()
