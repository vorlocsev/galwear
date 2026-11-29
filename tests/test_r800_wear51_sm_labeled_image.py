"""Synthetic platform context resolution and payload identity tests."""
from pathlib import Path
import stat
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_labeled_image as m

class LabeledImageTests(unittest.TestCase):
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

if __name__=="__main__":
    unittest.main()
