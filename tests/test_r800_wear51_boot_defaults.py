import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
from r800_wear51_boot_defaults import select_member,read_private
from r800_wear51_sm_labeled_image import sha


class TestBootDefaults(unittest.TestCase):
    def test_exact_candidates_only(self):
        same={"bytes":4,"sha256":"a"*64}
        self.assertEqual(select_member("system_a",{"/build.prop":same,"/system/build.prop":same}),"/system/build.prop")
        self.assertEqual(select_member("vendor",{"/build.prop":same,"/vendor/build.prop":same}),"/build.prop")
        self.assertEqual(select_member("system_ext",{"/system_ext/build.prop":same}),"/system_ext/build.prop")
        self.assertIsNone(select_member("product",{}))
        for part,rows in (("system",{}),("vendor",{}),("system",{"/etc/build.prop":same}),
                          ("system",{"/build.prop":same,"/system/build.prop":{**same,"sha256":"b"*64}}),
                          ("system",{"/system/build.prop":{**same,"bytes":True}}),("boot",{"/build.prop":same})):
            with self.assertRaises(ValueError):
                select_member(part,rows)

    def test_private_input_identity(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            target=root/"system.prop"
            raw=b"ro.build.version.sdk=35\n"
            target.write_bytes(raw)
            target.chmod(0o400)
            self.assertEqual(read_private(root,"system.prop",sha(raw),len(raw)),raw)
            for digest,size in (("b"*64,len(raw)),(sha(raw),len(raw)+1)):
                with self.assertRaises(ValueError):
                    read_private(root,"system.prop",digest,size)
            target.chmod(0o600)
            with self.assertRaises(ValueError):
                read_private(root,"system.prop",sha(raw))
