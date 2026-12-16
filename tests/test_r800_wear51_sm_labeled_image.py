"""Synthetic platform context resolution and payload identity tests."""
from pathlib import Path
import stat
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_labeled_image as m

class LabeledImageTests(unittest.TestCase):
    def test_dm_labels_distinguish_dynamic_mountpoint_from_required_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"file_contexts"
            static="/dev/device-mapper -c u:object_r:dm_device:s0\n/apex -d u:object_r:apex_mnt_dir:s0\n"
            dynamic="/apex/com.android.runtime@1"
            paths={"/dev/device-mapper":stat.S_IFCHR,"/apex":stat.S_IFDIR,dynamic:stat.S_IFDIR}
            path.write_text(static)
            self.assertEqual(m.resolve_labels(path,paths,dm_nodes=True),
                {"/dev/device-mapper":"u:object_r:dm_device:s0",
                 "/apex":"u:object_r:apex_mnt_dir:s0",dynamic:None})
            path.write_text(static+dynamic+" -d u:object_r:system_file:s0\n")
            self.assertEqual(m.resolve_labels(path,paths,dm_nodes=True)[dynamic],
                "u:object_r:system_file:s0")
            for incomplete in (static.splitlines()[0]+"\n",static.splitlines()[1]+"\n"):
                path.write_text(incomplete)
                with self.assertRaisesRegex(ValueError,"Unresolved platform file context"):
                    m.resolve_labels(path,paths,dm_nodes=True)
            with self.assertRaisesRegex(ValueError,"Unexpected device mapper"):
                m.resolve_labels(path,{"/apex":stat.S_IFDIR},dm_nodes=True)
            with self.assertRaisesRegex(ValueError,"Conflicting diagnostic"):
                m.resolve_labels(path,paths,dm_nodes=True,loop_nodes=True)

    def test_stream_hash_python310_compatibility(self):
        import io
        from unittest.mock import patch
        data=b"original APEX payload"*120000
        with patch.object(m.hashlib,"file_digest",side_effect=AssertionError("Python 3.11 only"),create=True):
            for raw in (b"",b"small",data):
                self.assertEqual(m.stream_sha256(io.BytesIO(raw)),m.sha(raw))

    def test_mke2fs_version_and_features(self):
        old,options=m.mkfs_options("mke2fs 1.46.5 (30-Dec-2021)\n")
        self.assertEqual(old,"1.46.5")
        self.assertNotIn("orphan_file",options)
        self.assertIn("^orphan_file",m.mkfs_options("mke2fs 1.47.0\n")[1])
        for bad in ("unknown","mke2fs 1.45.0"):
            with self.assertRaises(ValueError):
                m.mkfs_options(bad)
        good="Filesystem features: ext_attr filetype extent\nBlock size: 4096\n"
        self.assertEqual(m.inspect_ext4_features(good),["ext_attr","extent","filetype"])
        for bad in (good.replace("extent","extent orphan_file"),
                    good.replace("extent","extent metadata_csum"),
                    good.replace("extent",""),good.replace("4096","1024")):
            with self.assertRaises(ValueError):
                m.inspect_ext4_features(bad)

    def test_real_ext4_roundtrip(self):
        import os
        import shutil
        tools=("mke2fs","debugfs","e2fsck","dumpe2fs")
        if not all(shutil.which(x) for x in tools):
            if os.environ.get("GALWEAR_REQUIRE_EXT4_TEST")=="1":
                self.fail("Required ext4 tools unavailable")
            self.skipTest("Ext4 tools unavailable outside donor CI")
        data=b"synthetic executable fixture"
        contexts=(b"/system(/.*)? u:object_r:system_file:s0\n"
                  b"/system/bin/servicemanager u:object_r:servicemanager_exec:s0\n")
        members={m.SERVICE:{"bytes":len(data),"sha256":m.sha(data),"mode":0o555}}
        with tempfile.TemporaryDirectory() as tmp:
            result=m.prepare(members,{m.SERVICE:data},contexts,m.sha(contexts),Path(tmp))
            self.assertEqual(result["status"],"PRIVATE_SM_ORIGINAL_APEX_PLATFORM_LABELED_EXT4_READBACK_ONLY",result)
            self.assertTrue(result["xattr_readback_verified"])
            self.assertTrue(result["payload_readback_verified"])
            self.assertTrue(result["ownership_readback_verified"])
            self.assertFalse(result["guest_mounted"])
            self.assertFalse(result["safe_to_flash"])
            self.assertEqual(list(Path(tmp).iterdir()),[])

    def test_platform_lookup_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"file_contexts"
            path.write_bytes(b"/system(/.*)? u:object_r:system_file:s0\n"
                             b"/system/bin/servicemanager u:object_r:servicemanager_exec:s0\n")
            labels=m.resolve_labels(path,{"/system":stat.S_IFDIR|0o755,
                                        m.SERVICE:stat.S_IFREG|0o555})
            self.assertEqual(labels[m.SERVICE],"u:object_r:servicemanager_exec:s0")
            self.assertEqual(labels["/system"],"u:object_r:system_file:s0")
            with self.assertRaises(ValueError):
                m.resolve_labels(path,{m.SERVICE:stat.S_IFREG,"/apex":stat.S_IFDIR})

    def test_property_storage_original_type_contract(self):
        paths={"/dev/__properties__":stat.S_IFDIR,
               "/dev/__properties__/property_info":stat.S_IFREG}
        raw=(b"/dev/__properties__ u:object_r:properties_device:s0\n"
             b"/dev/__properties__/property_info u:object_r:property_info:s0\n")
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"file_contexts"
            path.write_bytes(raw)
            self.assertEqual(m.resolve_labels(path,paths,property_storage=True),
                             {"/dev/__properties__":"u:object_r:properties_device:s0",
                              "/dev/__properties__/property_info":"u:object_r:property_info:s0"})
            with self.assertRaises(ValueError):
                m.resolve_labels(path,paths)
            with self.assertRaises(ValueError):
                m.resolve_labels(path,{"/dev/__properties__":stat.S_IFDIR},property_storage=True)
            path.write_bytes(raw.replace(b"properties_device",b"property_data_file"))
            with self.assertRaisesRegex(ValueError,"property_data_file"):
                m.resolve_labels(path,paths,property_storage=True)
            path.write_bytes(raw.replace(b"u:object_r:property_info:s0",b"u:object_r:property_data_file:s0"))
            with self.assertRaises(ValueError):
                m.resolve_labels(path,paths,property_storage=True)

    def test_payload_identity(self):
        raw=b"original"
        row={"bytes":len(raw),"sha256":m.sha(raw),"mode":0o555}
        paths,total=m.validate_members({m.SERVICE:row},{m.SERVICE:raw})
        self.assertEqual(total,len(raw))
        self.assertTrue(stat.S_ISDIR(paths["/system/bin"]))
        with self.assertRaises(ValueError):
            m.validate_members({m.SERVICE:row},{m.SERVICE:b"tampered"})
        for path in ("/system/../bad","/system/bad name","/dev/binder","/system/a\nb"):
            with self.assertRaises(ValueError):
                m.validate_path(path)

    def test_apex_origin_exact_mapping(self):
        self.assertEqual(m.apex_origin("/apex/com.android.art"),("art","/"))
        self.assertEqual(m.apex_origin("/apex/com.android.runtime/lib/bionic/libc.so"),
                         ("runtime","/lib/bionic/libc.so"))
        for path in ("/apex/com.android.art.fake/lib/a.so","/apex/com.android.art/../bad",
                     "/system/bin/servicemanager"):
            with self.assertRaises(ValueError):
                m.apex_origin(path)

    def test_apex_original_labels_require_source_and_payload(self):
        from unittest.mock import patch
        raw=b"original APEX library"
        path="/apex/com.android.art/lib/libexample.so"
        member={path:{"bytes":len(raw),"sha256":m.sha(raw),"mode":0o444}}
        paths={"/apex/com.android.art":stat.S_IFDIR|0o755,path:stat.S_IFREG|0o444}
        with tempfile.TemporaryDirectory() as tmp:
            image=Path(tmp)/"original.img"
            image.write_bytes(b"fixture")
            source={"art":("debugfs",image,Path(tmp))}
            with self.assertRaises(ValueError):
                m.original_apex_labels(paths,member,{})
            with patch.object(m,"read_original_xattr",return_value=("u:object_r:system_file:s0",b"u:object_r:system_file:s0")), \
                 patch("r800_framework_inventory.ext4_member",return_value=raw):
                labels,values,evidence=m.original_apex_labels(paths,member,source)
                self.assertEqual(set(labels),set(paths))
                self.assertEqual(values[path],b"u:object_r:system_file:s0")
                self.assertEqual(evidence[path]["source_path"],"/lib/libexample.so")
                self.assertEqual(evidence[path]["source_image_sha256"],m.sha(b"fixture"))
            with patch.object(m,"read_original_xattr",return_value=("u:object_r:system_file:s0",b"u:object_r:system_file:s0")), \
                 patch("r800_framework_inventory.ext4_member",return_value=b"changed"):
                with self.assertRaises(ValueError):
                    m.original_apex_labels(paths,member,source)

if __name__=="__main__":
    unittest.main()
