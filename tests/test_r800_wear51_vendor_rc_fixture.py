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


    def test_fixture_delta_requires_exact_members_and_labels(self):
        raw=b"# inert\n"
        label={"context":"u:object_r:vendor_configs_file:s0","xattr_sha256":"a"*64}
        control={"status":"PRIVATE_DERIVED_BORINGSSL_REGULAR_RC_EXT4_READBACK_ONLY",
                 "safe_to_flash":False,"android_init_started":False,
                 "all_original_members_readback_verified":True,"symlinks":{},
                 "source_inode_labels":{"/vendor":label},"members":{},
                 "source_sha":"b"*40,"factory_sha256":"c"*64,"image_sha256":"d"*64,"image_bytes":64}
        variant={"status":"PRIVATE_DERIVED_INERT_VENDOR_RC_EXT4_READBACK_ONLY",
                 "source_sha":control["source_sha"],"factory_sha256":control["factory_sha256"],
                 "control_image_sha256":control["image_sha256"],"image_sha256":"e"*64,"image_bytes":64,
                 "added_fixture_paths":list(fixture.ORIGINS),"candidate_sha256":fixture.sha(raw),
                 "source_inode_labels":{**control["source_inode_labels"],**{p:label for p in fixture.ORIGINS}},
                 "members":{fixture.TARGET:{"sha256":fixture.sha(raw),"bytes":len(raw),"mode":0o444}},
                 "control_disk_unchanged":True,"all_declared_members_readback_verified":True,
                 "safe_to_flash":False,"commands_executed":False,"android_init_parser_verified":False}
        self.assertTrue(fixture.verify_fixture_delta(control,variant,raw))
        for bad in ({**variant,"members":{}},{**variant,"image_sha256":control["image_sha256"]},
                    {**variant,"source_inode_labels":{"/vendor":label}},
                    {**variant,"candidate_sha256":"f"*64}):
            with self.assertRaises(ValueError):
                fixture.verify_fixture_delta(control,bad,raw)
