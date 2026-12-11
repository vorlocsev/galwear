import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_vendor_rc_fixture as fixture


class VendorRCFixtureTests(unittest.TestCase):
    def test_exact_delta_rejects_overlap(self):
        control={"status":"PRIVATE_DERIVED_BORINGSSL_REGULAR_RC_EXT4_READBACK_ONLY",
                 "safe_to_flash":False,"android_init_started":False,
                 "all_original_members_readback_verified":True,"symlinks":{},
                 "source_inode_labels":{"/vendor":{}},"members":{}}
        self.assertTrue(fixture.verify_new_paths(control))
        for bad in ({**control,"members":{fixture.TARGET:{}}},
                    {**control,"source_inode_labels":{"/vendor":{},"/vendor/etc":{}}},
                    {**control,"safe_to_flash":True}):
            with self.assertRaises(ValueError):
                fixture.verify_new_paths(bad)

    def test_private_label_inputs_bound_to_origins_and_bytes(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            rows={}
            raw=b"u:object_r:vendor_configs_file:s0\0"
            for i,(target,origin) in enumerate(fixture.ORIGINS.items()):
                name=f"label-{i}"
                path=root/name
                path.write_bytes(raw)
                path.chmod(0o400)
                rows[target]={"source_path":origin,"private_file":name,
                              "context":raw.rstrip(b"\0").decode(),"xattr_sha256":fixture.sha(raw)}
            report={"status":"ORIGINAL_VENDOR_RC_LABELS_ONLY","source_sha":"a"*40,
                    "vendor_sha256":"b"*64,"factory_sha256":"c"*64,"safe_to_flash":False,"rows":rows}
            self.assertEqual(set(fixture.label_inputs(report,root,"a"*40,"b"*64,"c"*64)),set(fixture.ORIGINS))
            rows[fixture.TARGET]["source_path"]="/wrong"
            with self.assertRaises(ValueError):
                fixture.label_inputs(report,root,"a"*40,"b"*64,"c"*64)
