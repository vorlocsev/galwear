"""Synthetic platform context resolution and payload identity tests."""
from pathlib import Path
import stat
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_labeled_image as m

class LabeledImageTests(unittest.TestCase):
    def test_stream_hash_python310_compatibility(self):
        import io
        from unittest.mock import patch
        data=b"original APEX payload"*120000
        with patch.object(m.hashlib,"file_digest",side_effect=AssertionError("Python 3.11 only"),create=True):
            for raw in (b"",b"small",data):
                self.assertEqual(m.stream_sha256(io.BytesIO(raw)),m.sha(raw))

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
