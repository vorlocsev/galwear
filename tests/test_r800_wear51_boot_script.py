import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_boot_script as boot


class BootScriptIntakeTests(unittest.TestCase):
    def test_literal_hints_are_not_parser_acceptance(self):
        raw=(b"# comment\nimport /system/etc/init/hw/init.usb.rc\n"
             b"import /vendor/etc/init/hw/init.$" b"{ro.hardware}.rc\n"
             b"import /system/../vendor/init.rc\n"
             b"service servicemanager /system/bin/servicemanager\n"
             b"    import /not/a/top-level.rc\n"
             b"import /first \\\nimport /continuation.rc\n")
        report=boot.lexical_hints(raw)
        self.assertEqual(report["literal_import_candidates"],["/system/etc/init/hw/init.usb.rc"])
        self.assertEqual(report["unresolved_import_directive_count"],3)
        self.assertEqual(report["literal_service_executable_candidates"],
                         [{"name":"servicemanager","executable":"/system/bin/servicemanager"}])
        self.assertFalse(report["import_closure_verified"])
        self.assertFalse(report["android_init_parser_verified"])

    def test_invalid_input_rejected(self):
        for raw in (b"",b"import /a\0",b"\xff",b"x"*(boot.MAX_RC+1),b"x"*8193):
            with self.subTest(raw_length=len(raw)),self.assertRaises(ValueError):
                boot.lexical_hints(raw)

    def test_private_stage_preserves_exact_bytes_and_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"private"
            raw=b"import /system/etc/init/hw/init.usb.rc\n"
            context="u:object_r:system_file:s0"
            label=context.encode()+b"\0"
            with patch.object(boot,"checkout_sha"),patch.object(boot.os,"geteuid",return_value=1000), \
                    patch.object(boot,"ext4_member",return_value=raw) as member, \
                    patch.object(boot,"read_original_xattr",return_value=(context,label)):
                result=boot.stage_original_boot_script("debugfs","system.img",Path(tmp),root,"a"*40,"b"*64,"c"*64)
            self.assertEqual(member.call_args.args[2],boot.BOOT_RC)
            self.assertEqual((root/"init.rc").read_bytes(),raw)
            self.assertEqual((root/"init.rc.xattr").read_bytes(),label)
            self.assertEqual((root/"init.rc").stat().st_mode&0o777,0o400)
            self.assertEqual(result["sha256"],boot.sha(raw))
            self.assertEqual(result["xattr_sha256"],boot.sha(label))
            self.assertFalse(result["original_boot_script_parsed_verified"])
            self.assertFalse(result["safe_to_flash"])
            entries=boot.boot_script_entries(result,root,result)
            self.assertEqual(set(entries),{boot.BOOT_RC,*boot.BOOT_DIRS})
            self.assertEqual(entries[boot.BOOT_RC]["sha256"],boot.sha(raw))
            for path in boot.BOOT_DIRS:
                self.assertEqual(entries[path]["bytes"],0)
            for bad in ({**result,"source_sha":"z"*40},{**result,"safe_to_flash":True},
                        {**result,"parent_inode_labels":{}},{**result,"sha256":"d"*64}):
                with self.assertRaises(ValueError):
                    boot.boot_script_entries(bad,root,result)
            (root/"init.rc").chmod(0o600)
            with self.assertRaises(ValueError):
                boot.boot_script_entries(result,root,result)

    def test_missing_original_file_is_not_substituted(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(boot,"checkout_sha"), \
                patch.object(boot.os,"geteuid",return_value=1000),patch.object(boot,"ext4_member",return_value=None):
            root=Path(tmp)/"private"
            with self.assertRaises(ValueError):
                boot.stage_original_boot_script("debugfs","system.img",Path(tmp),root,"a"*40,"b"*64,"c"*64)
            self.assertFalse(root.exists())
