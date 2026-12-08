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
        self.assertEqual(report["unresolved_single_token_import_candidates"],
                         ["/vendor/etc/init/hw/init.$"+"{ro.hardware}.rc","/system/../vendor/init.rc"])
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
            baseline={"source_sha":result["source_sha"],"factory_sha256":result["factory_sha256"],
                      "base_image_sha256":"a"*64,"image_sha256":"b"*64,"image_bytes":64*1024**2,
                      "members":{},"source_inode_labels":{},"added_paths":[]}
            candidate={**baseline,"image_sha256":"c"*64,
                       "status":"PRIVATE_ORIGINAL_INIT_BOOT_SCRIPT_EXT4_READBACK_ONLY",
                       "members":{boot.BOOT_RC:{k:entries[boot.BOOT_RC][k] for k in ("sha256","bytes","mode")}},
                       "source_inode_labels":{p:{k:v[k] for k in ("context","xattr_sha256")} for p,v in entries.items()},
                       "added_paths":sorted(entries),"boot_script_sha256":result["sha256"],
                       "base_image_unchanged":True,"all_original_members_readback_verified":True,
                       "original_boot_script_disk_readback_verified":True,"minimal_control_disk_unchanged":True,
                       "android_init_started":False,"safe_to_flash":False,
                       "original_boot_script_parsed_verified":False,"property_service_ready_verified":False}
            with patch("r800_wear51_boot_defaults.defaults_manifest",return_value=b"/system u:object_r:system_file:s0 0 0755\n"):
                manifest=boot.boot_script_manifest(result,candidate,baseline,result,root)
                self.assertIn(boot.BOOT_RC.encode()+b" ",manifest)
                for bad in ({**candidate,"members":{}},{**candidate,"added_paths":[]},
                            {**candidate,"image_sha256":baseline["image_sha256"]},
                            {**candidate,"minimal_control_disk_unchanged":False},
                            {**candidate,"original_boot_script_parsed_verified":True}):
                    with self.assertRaises(ValueError):
                        boot.boot_script_manifest(result,bad,baseline,result,root)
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


    def test_direct_system_imports_do_not_substitute_root_or_dynamic_imports(self):
        raw=b"".join(("import "+path+"\n").encode() for path in
                     [*boot.SYSTEM_DIRECT_IMPORTS,boot.ROOT_IMPORT])
        raw+=b"import /vendor/etc/init/hw/init.$" b"{ro.hardware}.rc\n"
        context="u:object_r:system_file:s0"
        label=context.encode()+b"\0"
        with tempfile.TemporaryDirectory() as tmp,patch.object(boot,"checkout_sha"), \
                patch.object(boot.os,"geteuid",return_value=1000), \
                patch.object(boot,"read_original_xattr",return_value=(context,label)):
            root=Path(tmp)
            with patch.object(boot,"ext4_member",return_value=raw):
                main=boot.stage_original_boot_script("debugfs","system.img",root,root/"main","a"*40,"b"*64,"c"*64)
            child=b"service usb /system/bin/usb\n"
            with patch.object(boot,"ext4_member",return_value=child) as reader:
                report=boot.stage_direct_boot_imports("debugfs","system.img",root,root/"imports",
                    "a"*40,"b"*64,"c"*64,main,root/"main")
            self.assertEqual({call.args[2] for call in reader.call_args_list},set(boot.SYSTEM_DIRECT_IMPORTS))
            self.assertEqual(set(report["members"]),set(boot.SYSTEM_DIRECT_IMPORTS))
            self.assertEqual(report["root_import_deferred"],[boot.ROOT_IMPORT])
            self.assertEqual(report["main_unresolved_import_directive_count"],1)
            self.assertFalse(report["import_closure_verified"])
            self.assertFalse(report["safe_to_flash"])
            entries=boot.direct_import_entries(report,root/"imports",main,main)
            self.assertEqual(set(entries),set(boot.SYSTEM_DIRECT_IMPORTS))
            for bad in ({**report,"main_rc_sha256":"a"*64},{**report,"members":{}},
                        {**report,"root_import_deferred":[]},{**report,"import_closure_verified":True}):
                with self.assertRaises(ValueError):
                    boot.direct_import_entries(bad,root/"imports",main,main)
            for name in boot.SYSTEM_DIRECT_IMPORTS.values():
                self.assertEqual((root/"imports"/name).read_bytes(),child)
                self.assertEqual((root/"imports"/(name+".xattr")).read_bytes(),label)
            with patch.object(boot,"ext4_member",return_value=None):
                with self.assertRaises(ValueError):
                    boot.stage_direct_boot_imports("debugfs","system.img",root,root/"missing",
                        "a"*40,"b"*64,"c"*64,main,root/"main")
            self.assertFalse((root/"missing").exists())
            with patch.object(boot,"ext4_member") as reader:
                with self.assertRaises(ValueError):
                    boot.stage_direct_boot_imports("debugfs","system.img",root,root/"wrong",
                        "a"*40,"d"*64,"c"*64,main,root/"main")
                reader.assert_not_called()
