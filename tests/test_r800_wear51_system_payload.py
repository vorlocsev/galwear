import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_system_payload as p

class Payload(unittest.TestCase):
    def test_binder_boundary_requires_finish_init_and_original_jni(self):
        row={"status":"REVIEW_REQUIRED","exit_code":134,"timeout":False,"output_capped":False,
             "stderr_tail":"Binder driver '/dev/binder' could not be opened",
             "logdw_records":[{"message":"Load libframework-connectivity-tiramisu-jni.so using APEX ns com_android_tethering for caller /apex/com.android.tethering/javalib/framework-connectivity-t.jar: ok"},
                              {"message":"at com.android.internal.os.RuntimeInit.nativeFinishInit(Native method)"}]}
        self.assertTrue(p.binder_boundary(row))
        self.assertFalse(p.binder_boundary(dict(row,logdw_records=row["logdw_records"][:1])))
        self.assertFalse(p.binder_boundary(dict(row,timeout=True)))
    def test_archive_roundtrip_and_reject_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            guest=root/"guest"
            target=guest/"system/bin/app_process32"
            target.parent.mkdir(parents=True)
            data=b"original diagnostic ELF fixture"
            target.write_bytes(data)
            target.chmod(0o555)
            (target.parent/"linker").symlink_to(p.ALIAS_TARGET)
            members={"/system/bin/app_process32":{"sha256":hashlib.sha256(data).hexdigest(),"mode":0o555}}
            payload=p.snapshots(guest,members)
            rows=p.archive_entries(members,payload)
            self.assertNotIn("init",[r[0] for r in rows])
            self.assertEqual(rows[-2],("system/bin/linker",0o120777,p.ALIAS_TARGET.encode()))
            archive=root/"payload"
            p.write_newc(archive,rows)
            self.assertEqual(p.verify_newc(archive,rows),hashlib.sha256(archive.read_bytes()).hexdigest())
            archive.chmod(0o600)
            with archive.open("ab") as stream:
                stream.write(b"x")
            with self.assertRaises(ValueError):
                p.verify_newc(archive,rows)
            target.chmod(0o755)
            target.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                p.snapshots(guest,members)

if __name__=="__main__":
    unittest.main()
