from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_property_runtime_payload as m

class PropertyPayload(unittest.TestCase):
    def fixture(self):
        labels=m.paths()-{"/",m.PROBE_PATH,m.WRITER_PATH}
        apex="b"*64
        audit={"status":"PRIVATE_SM_ORIGINAL_APEX_PLATFORM_LABELED_EXT4_READBACK_ONLY",
               "xattr_readback_verified":True,"payload_readback_verified":True,
               "original_apex_xattrs_readback_verified":True,"platform_file_contexts_sha256":"c"*64,
               "platform_labels":{p:"u:object_r:system_file:s0" for p in labels if not p.startswith("/apex/")},
               "original_apex_labels":{p:{"provider":"runtime","source_image_sha256":apex,
                    "source_path":p.removeprefix("/apex/com.android.runtime") or "/",
                    "context":"u:object_r:system_file:s0"} for p in labels if p.startswith("/apex/")}}
        audit["original_apex_labels"][m.GUEST_INTERP]["context"]="u:object_r:system_linker_exec:s0"
        original={"source_sha":"a"*40,"system_sha256":m.SYSTEM_PIN,
                  "status":"WEAR51_MINIMAL_ARM32_RUNTIME_STATIC_ONLY",
                  "minimal_runtime":{"apex_payload_sha256":apex,
                      "files":{name:{"sha256":"d"*64} for name in m.RUNTIME}},
                  "zygote_intake":{"service_manager_linker":{"system_experiment":{"labeled_ext4_intake":audit}}}}
        return original,audit

    def test_exact_source_label_binding(self):
        original,audit=self.fixture()
        result=m.label_binding(original,"a"*40)
        self.assertEqual(set(result["labels"]),m.paths()-{"/",m.PROBE_PATH,m.WRITER_PATH})
        self.assertFalse(result["probe_label_bound"])
        self.assertFalse(result["safe_to_flash"])
        audit["original_apex_labels"][m.GUEST_INTERP]["source_image_sha256"]="0"*64
        with self.assertRaises(ValueError):
            m.label_binding(original,"a"*40)

    def test_no_alias_or_unrelated_paths(self):
        self.assertNotIn("/system/bin/linker",m.paths())
        self.assertNotIn("/system/bin/servicemanager",m.paths())
        self.assertIn(m.GUEST_INTERP,m.paths())
        with self.assertRaises(ValueError):
            m.runtime_path("unknown")

if __name__=="__main__":
    unittest.main()
