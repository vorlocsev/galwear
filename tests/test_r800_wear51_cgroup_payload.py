import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_cgroup_payload as payload


class CgroupPayloadTests(unittest.TestCase):
    def test_exact_private_vendor_member(self):
        source="a"*40
        raw=b'{"Profiles":[]}'
        label=b"u:object_r:vendor_configs_file:s0\0"
        target="/vendor/etc/task_profiles.json"
        origin="/etc/task_profiles.json"
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            payload.private_write(root/"member-0",raw)
            payload.private_write(root/"label-0",label)
            report={"source_sha":source,"partition":"vendor","image_sha256":"b"*64,
                    "factory_sha256":"c"*64,"status":"ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY",
                    "safe_to_flash":False,"cgroup_config_inventory":{"members":{origin:{
                        "status":"JSON_STRUCTURE_OBSERVED",**payload.summarize_json(raw,"task_profiles.json")}}},
                    "cgroup_private_payload":{"status":"PRIVATE_ORIGINAL_CGROUP_JSON_MEMBERS_ONLY",
                        "source_sha":source,"partition":"vendor","partition_sha256":"b"*64,
                        "factory_sha256":"c"*64,"safe_to_flash":False,"rows":{target:{
                            "source_path":origin,"sha256":payload.sha(raw),"bytes":len(raw),
                            "context":label.rstrip(b"\0").decode(),"xattr_sha256":payload.sha(label)}}}}
            self.assertEqual(payload.member_inputs(report,root,"vendor",source)[target][0],raw)
            with self.assertRaises(ValueError):
                payload.member_inputs(report,root,"vendor","d"*40)
            report["cgroup_private_payload"]["rows"][target]["sha256"]="f"*64
            with self.assertRaises(ValueError):
                payload.member_inputs(report,root,"vendor",source)

    def test_control_requires_same_kernel_and_exact_path_absence(self):
        source="a"*40
        control={"source_sha":source,"safe_to_flash":False,
                 "status":"PRIVATE_DERIVED_INERT_VENDOR_RC_EXT4_READBACK_ONLY",
                 "image_sha256":"b"*64,"members":{},"all_declared_members_readback_verified":True,
                 "source_inode_labels":{"/system/etc":{},"/vendor/etc":{}}}
        scan={"source_sha":source,"safe_to_flash":False,
              "status":"VIRT_WEAR51_INERT_R800_ROOT_VENDOR_DIRECT_IMPORT_SCAN_ONLY",
              "image_sha256":"b"*64,"original_import_failures_observed":{},
              "disk_hash_unchanged":True,"kernel_sha256":"c"*64,"config_sha256":"d"*64}
        build={"source_sha":source,"safe_to_flash":False,
               "status":"VIRT_CGROUPS_KERNEL_COMPILE_AND_GENERIC_BASELINE_ONLY",
               "control":{"compiled_kernel_sha256":"c"*64,"config_sha256":"d"*64},
               "variant":{"profile":"compat-policy-block-cgroups","cgroups_profile":True,
                          "compiled_kernel_sha256":"e"*64},
               "baseline":{"status":"VIRT_EMBEDDED_PID1_BOOT_ONLY","generic_kernel_sha256":"e"*64}}
        self.assertTrue(payload.verify_control(control,scan,build,source))
        for bad in ({**control,"members":{"/system/etc/cgroups.json":{}}},
                    {**control,"source_inode_labels":{"/vendor/etc":{}}}):
            with self.assertRaises(ValueError):
                payload.verify_control(bad,scan,build,source)
        with self.assertRaises(ValueError):
            payload.verify_control(control,{**scan,"kernel_sha256":"f"*64},build,source)
