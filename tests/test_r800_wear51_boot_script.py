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


    def test_root_env_lookup_keeps_alias_and_absence_distinct(self):
        from types import SimpleNamespace
        import r800_extract_ext4
        context="u:object_r:system_file:s0"
        label=context.encode()+b"\0"
        main={"source_sha":"a"*40,"system_sha256":"b"*64,"factory_sha256":"c"*64,
              "literal_import_candidates":[boot.ROOT_IMPORT],"sha256":"d"*64}
        ramdisk={"source_sha":"a"*40,"factory_sha256":"c"*64,"safe_to_flash":False,
                 "boot_sha256":"e"*64,"root_import_absence_verified":True}
        observations=[
            SimpleNamespace(stdout='Inode: 42 Type: symlink\nFast link dest: "/system/etc/init/hw/init.environ.rc"\n',stderr=""),
            SimpleNamespace(stdout="Inode: 43 Type: regular\n",stderr=""),
            SimpleNamespace(stdout="",stderr="File not found by ext2_lookup")]
        with tempfile.TemporaryDirectory() as tmp,patch.object(boot,"checkout_sha"), \
                patch.object(boot.os,"geteuid",return_value=1000), \
                patch.object(r800_extract_ext4,"command",side_effect=observations), \
                patch.object(boot,"ext4_member",return_value=b"on init\n") as reader, \
                patch.object(boot,"read_original_xattr",return_value=(context,label)):
            root=Path(tmp)
            result=boot.inspect_system_root_env("debugfs","system.img",root,root/"env",
                "a"*40,"b"*64,"c"*64,main,ramdisk)
            reader.assert_called_once()
            self.assertEqual(result["candidates"][boot.ROOT_IMPORT]["status"],"SYMLINK_NOT_FOLLOWED")
            self.assertEqual(result["candidates"][boot.ROOT_ENV_CANDIDATES[2]]["status"],"ABSENT_AT_SELECTED_PATH")
            self.assertFalse(result["root_system_member_retained"])
            self.assertFalse(result["effective_root_import_verified"])
            self.assertEqual((root/"env/candidate-1.rc").read_bytes(),b"on init\n")

    def test_import_literals_do_not_choose_between_conflicting_sources(self):
        raw=b"ro.zygote=zygote32\nro.zygote=zygote64\nro.hardware=\nro.serialno=private\n"
        with tempfile.TemporaryDirectory() as tmp,patch.object(boot,"checkout_sha"):
            root=Path(tmp)
            path=root/"system.prop"
            path.write_bytes(raw)
            path.chmod(0o400)
            defaults={"status":"PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY",
                      "source_sha":"a"*40,"factory_sha256":"b"*64,"private_readback_verified":True,
                      "partitions":{"system":{"build_prop_present":True,"sha256":boot.sha(raw),"bytes":len(raw)}}}
            ramdisk={"source_sha":"a"*40,"factory_sha256":"b"*64,"safe_to_flash":False,
                     "boot_sha256":"c"*64,"boot_header_hardware_candidates":[]}
            result=boot.import_property_literals(defaults,root,ramdisk,"a"*40)
            self.assertEqual(result["literal_candidates"]["ro.zygote"],["zygote32","zygote64"])
            self.assertEqual(result["literal_candidates"]["ro.hardware"],[])
            self.assertEqual(len(result["build_prop_records"]),3)
            self.assertFalse(result["dynamic_imports_resolved"])
            self.assertFalse(result["safe_to_flash"])


    def test_zygote32_candidate_paths_are_fixed(self):
        templates=sorted(boot.ZYGOTE_IMPORTS)
        main={"unresolved_single_token_import_candidates":templates}
        self.assertEqual(boot.zygote32_candidates(main),[
            "/system/etc/init/hw/init.boringssl.zygote32.rc",
            "/system/etc/init/hw/init.zygote32.rc"])
        for bad in ([],templates[:1],templates+templates):
            with self.assertRaises(ValueError):
                boot.zygote32_candidates({"unresolved_single_token_import_candidates":bad})

    def test_zygote32_literal_binding_and_negative_controls(self):
        from unittest.mock import patch
        from tempfile import TemporaryDirectory
        from pathlib import Path
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            rc=root/"rc"
            rc.mkdir(mode=0o700)
            props=root/"props"
            props.mkdir(mode=0o700)
            vendor=b"ro.zygote=zygote32\n"
            (props/"vendor.prop").write_bytes(vendor)
            (props/"vendor.prop").chmod(0o400)
            identity={"source_sha":"a"*40,"system_sha256":"b"*64,"factory_sha256":"c"*64}
            main={**identity,"sha256":"d"*64,"unresolved_single_token_import_candidates":sorted(boot.ZYGOTE_IMPORTS)}
            members={}
            label=b"u:object_r:system_file:s0\0"
            for path in boot.zygote32_candidates(main):
                name=path.rsplit("/",1)[1]
                raw=b"on init\n"
                for suffix,data in (("",raw),(".xattr",label)):
                    target=rc/(name+suffix)
                    target.write_bytes(data)
                    target.chmod(0o400)
                members[path]={"private_name":name,"bytes":len(raw),"sha256":boot.sha(raw),
                               "context":"u:object_r:system_file:s0","xattr_sha256":boot.sha(label),
                               **boot.lexical_hints(raw)}
            flags={"effective_property_values_verified":False,"dynamic_imports_resolved":False,
                   "import_closure_verified":False,"safe_to_flash":False}
            candidates={**identity,**flags,"status":"PRIVATE_ORIGINAL_ZYGOTE32_RC_CANDIDATES_ONLY",
                        "main_rc_sha256":main["sha256"],"candidate_value":"zygote32",
                        "members":members,"private_readback_verified":True,
                        "unretained_candidates":{},"all_zygote_candidates_retained":True}
            record={"key":"ro.zygote","value":"zygote32","line":1,"partition":"vendor",
                    "file_sha256":boot.sha(vendor)}
            literals={**identity,**flags,"status":"ORIGINAL_IMPORT_PROPERTY_LITERALS_ONLY",
                      "literal_candidates":{"ro.zygote":["zygote32"]},"build_prop_records":[record]}
            defaults={**identity,"status":"PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY",
                      "private_readback_verified":True,"partitions":{"vendor":{"sha256":boot.sha(vendor),"bytes":len(vendor)}}}
            result=boot.bind_zygote32_literals(main,identity,candidates,rc,literals,defaults,props)
            self.assertEqual(result["vendor_property_record"],record)
            self.assertEqual(set(result["members"]),set(members))
            self.assertFalse(result["dynamic_imports_resolved"])
            self.assertTrue(result["all_zygote_candidates_retained"])
            omitted=sorted(members)[0]
            name=omitted.rsplit("/",1)[1]
            (rc/name).unlink()
            (rc/(name+".xattr")).unlink()
            partial={**candidates,"members":{k:v for k,v in members.items() if k!=omitted},
                     "unretained_candidates":{omitted:{"status":"SYMLINK_NOT_FOLLOWED","bytes":8,"target":"other.rc"}},
                     "all_zygote_candidates_retained":False}
            result=boot.bind_zygote32_literals(main,identity,partial,rc,literals,defaults,props)
            self.assertFalse(result["all_zygote_candidates_retained"])
            self.assertNotIn(omitted,result["members"])
            self.assertEqual(result["unretained_candidates"],partial["unretained_candidates"])
            self.assertFalse(result["dynamic_imports_resolved"])
            for bad in ({**partial,"all_zygote_candidates_retained":True},
                        {**partial,"unretained_candidates":{}},
                        {**partial,"unretained_candidates":{omitted:{"status":"REGULAR_NONEMPTY","bytes":8}}}):
                with self.assertRaises(ValueError):
                    boot.bind_zygote32_literals(main,identity,bad,rc,literals,defaults,props)
            for bad in ({**literals,"literal_candidates":{"ro.zygote":["zygote32","zygote64"]}},
                        {**literals,"build_prop_records":[{**record,"line":2}]},
                        {**literals,"effective_property_values_verified":True}):
                with self.assertRaises(ValueError):
                    boot.bind_zygote32_literals(main,identity,candidates,rc,bad,defaults,props)


    def test_zygote_inode_classification(self):
        from types import SimpleNamespace
        import r800_extract_ext4
        path="/system/etc/init/hw/init.boringssl.zygote32.rc"
        cases=[
            ("","File not found by ext2_lookup","ABSENT_AT_SELECTED_PATH"),
            ("Inode: 42 Type: regular\nSize: 0\n","","EMPTY_REGULAR_NOT_STAGED"),
            ("Inode: 42 Type: regular\nSize: 12\n","","REGULAR_NONEMPTY"),
            ('Inode: 42 Type: symlink\nSize: 11\nFast link dest: "other.rc"\n',"","SYMLINK_NOT_FOLLOWED"),
            ("Inode: 42 Type: directory\nSize: 4096\n","","UNSUPPORTED_INODE_TYPE"),
        ]
        for stdout,stderr,status in cases:
            with patch.object(r800_extract_ext4,"command",return_value=SimpleNamespace(stdout=stdout,stderr=stderr)):
                self.assertEqual(boot.inspect_zygote_candidate_inode("debugfs","system.img",path)["status"],status)
        with patch.object(r800_extract_ext4,"command",return_value=SimpleNamespace(stdout="",stderr="I/O error")):
            with self.assertRaises(ValueError):
                boot.inspect_zygote_candidate_inode("debugfs","system.img",path)


    def test_exact_boringssl_alias_retained_without_host_symlink(self):
        identity={"source_sha":"a"*40,"system_sha256":"b"*64,"factory_sha256":"c"*64}
        main={**identity,"sha256":"d"*64,"unresolved_single_token_import_candidates":sorted(boot.ZYGOTE_IMPORTS)}
        link={"status":"SYMLINK_NOT_FOLLOWED","bytes":len(boot.BORINGSSL_TARGET_NAME),"target":boot.BORINGSSL_TARGET_NAME}
        candidates={**identity,"status":"PRIVATE_ORIGINAL_ZYGOTE32_RC_CANDIDATES_ONLY",
                    "private_readback_verified":True,"main_rc_sha256":main["sha256"],
                    "unretained_candidates":{boot.BORINGSSL_ALIAS:link},"safe_to_flash":False}
        binding={**candidates,"status":"ORIGINAL_ZYGOTE32_LITERAL_BOUND_RC_CANDIDATES_ONLY"}
        raw=b"on init\n"
        context="u:object_r:system_file:s0"
        label=context.encode()+b"\0"
        with tempfile.TemporaryDirectory() as tmp,patch.object(boot,"checkout_sha"), \
                patch.object(boot.os,"geteuid",return_value=1000), \
                patch.object(boot,"inspect_zygote_candidate_inode",side_effect=[
                    link,{"status":"REGULAR_NONEMPTY","bytes":len(raw)}]), \
                patch.object(boot,"ext4_member",return_value=raw) as reader, \
                patch.object(boot,"read_original_xattr",return_value=(context,label)):
            root=Path(tmp)/"alias"
            result=boot.stage_boringssl_alias("debugfs","system.img",Path(tmp),root,
                        "a"*40,"b"*64,"c"*64,main,candidates)
            reader.assert_called_once_with("debugfs","system.img",boot.BORINGSSL_TARGET,boot.MAX_RC,Path(tmp))
            self.assertFalse(any(p.is_symlink() for p in root.iterdir()))
            verified=boot.verify_boringssl_alias(result,root,binding)
            self.assertEqual(verified["target"]["sha256"],boot.sha(raw))
            self.assertFalse(verified["guest_symlink_resolution_verified"])
            for bad in ({**result,"alias":{**result["alias"],"target":"../other.rc"}},
                        {**result,"guest_symlink_resolution_verified":True},
                        {**result,"target":{**result["target"],"sha256":"e"*64}}):
                with self.assertRaises(ValueError):
                    boot.verify_boringssl_alias(bad,root,binding)


    def test_zygote_disk_plan_preserves_distinct_alias(self):
        regular={"bytes":8,"sha256":"a"*64,"context":"u:object_r:system_file:s0","xattr_sha256":"b"*64}
        alias={"bytes":len(boot.BORINGSSL_TARGET_NAME),"target_sha256":boot.sha(boot.BORINGSSL_TARGET_NAME.encode()),
               "context":regular["context"],"xattr_sha256":"c"*64}
        binding={"members":{boot.ZYGOTE32_RC:regular},"unretained_candidates":{boot.BORINGSSL_ALIAS:{}}}
        verified={"alias":alias,"target":{**regular,"bytes":9}}
        with patch.object(boot,"bind_zygote32_literals",return_value=binding), \
                patch.object(boot,"verify_boringssl_alias",return_value=verified):
            entries=boot.zygote_disk_entries(*([None]*9))
            self.assertEqual(set(entries),{boot.ZYGOTE32_RC,boot.BORINGSSL_ALIAS,boot.BORINGSSL_TARGET})
            self.assertEqual(entries[boot.BORINGSSL_ALIAS]["symlink_target"],boot.BORINGSSL_TARGET_NAME)
            self.assertEqual(entries[boot.BORINGSSL_ALIAS]["mode"],0o777)
            self.assertNotIn("symlink_target",entries[boot.BORINGSSL_TARGET])
            self.assertEqual(entries[boot.ZYGOTE32_RC]["mode"],0o444)
            binding["members"]={}
            with self.assertRaises(ValueError):
                boot.zygote_disk_entries(*([None]*9))


    def test_guest_alias_marker_requires_exact_order_and_no_early_heartbeat(self):
        from r800_wear51_boot_defaults import verify_zygote_alias_marker
        from r800_qemu_user_init import HEARTBEAT_PREFIX
        regular=b"r800-init-policy: PASS fixture"
        alias=b"r800-zygote-rc: alias=PASS same-inode=1 bytes=392 label=PASS enforcing=1"
        verify_zygote_alias_marker([regular,alias],regular)
        for lines in ([regular],[alias,regular],[regular,alias,alias],
                      [regular,HEARTBEAT_PREFIX+b"1",alias],
                      [regular,alias.replace(b"bytes=392",b"bytes=391")],
                      [regular,alias,b"r800-zygote-rc: alias=FAIL"]):
            with self.assertRaises(ValueError):
                verify_zygote_alias_marker(lines,regular)


    def test_zygote_guest_manifest_excludes_backing_root_and_separate_alias(self):
        from r800_wear51_init_payload import policy_manifest
        context="u:object_r:system_file:s0"
        label={"context":context,"xattr_sha256":"a"*64}
        bootstrap={"source_inode_labels":{"/":label,"/system":label,
                                           "/system/bin":label,"/system/bin/init":label}}
        base=b"/system u:object_r:system_file:s0 0 0755\n/system/bin u:object_r:system_file:s0 0 0755\n/system/bin/init u:object_r:system_file:s0 12 0555\n"
        entries={"/apex":{**label,"bytes":0,"mode":0o755},
                 boot.ZYGOTE32_RC:{**label,"bytes":878,"mode":0o444},
                 boot.BORINGSSL_TARGET:{**label,"bytes":392,"mode":0o444},
                 boot.BORINGSSL_ALIAS:{**label,"bytes":29,"mode":0o777,
                                     "symlink_target":boot.BORINGSSL_TARGET_NAME}}
        members={"/system/bin/init":{"bytes":12},boot.ZYGOTE32_RC:{"bytes":878},
                 boot.BORINGSSL_TARGET:{"bytes":392}}
        with patch("r800_wear51_init_payload.policy_manifest",return_value=base) as canonical:
            result=boot.zygote_guest_manifest(bootstrap,entries,members)
            canonical.assert_called_once_with(bootstrap)
            paths=[line.split()[0] for line in result.splitlines()]
            self.assertEqual(paths,sorted(paths))
            self.assertEqual(paths[0],b"/apex")
            self.assertNotIn(b"/",paths)
            self.assertNotIn(boot.BORINGSSL_ALIAS.encode(),paths)
            self.assertIn(boot.BORINGSSL_TARGET.encode(),paths)
            self.assertIn(boot.ZYGOTE32_RC.encode(),paths)
            for bad in ({**entries,"/":{**label,"bytes":0,"mode":0o755}},
                        {**entries,"/system/bin/init":{**label,"bytes":12,"mode":0o444}},
                        {**entries,"/not-guest-path":{**label,"bytes":0,"mode":0o755}},
                        {**entries,boot.BORINGSSL_ALIAS:{**entries[boot.BORINGSSL_ALIAS],"symlink_target":"other.rc"}}):
                with self.assertRaises(ValueError):
                    boot.zygote_guest_manifest(bootstrap,bad,members)
        with patch("r800_wear51_init_payload.policy_manifest",return_value=b"/ u:object_r:rootfs:s0 0 0755\n"+base):
            with self.assertRaises(ValueError):
                boot.zygote_guest_manifest(bootstrap,entries,members)


    def test_root_env_archive_input_exact_original_bytes(self):
        from tempfile import TemporaryDirectory
        identity={"source_sha":"a"*40,"system_sha256":"b"*64,"factory_sha256":"c"*64}
        main={**identity,"sha256":"d"*64,"literal_import_candidates":[boot.ROOT_IMPORT]}
        raw=b"#"+b"x"*619+b"\n"
        label=b"u:object_r:rootfs:s0\0"
        row={"status":"REGULAR_PRIVATE_READBACK","private_name":"candidate-0.rc","bytes":621,
             "sha256":boot.sha(raw),"context":"u:object_r:rootfs:s0","xattr_sha256":boot.sha(label),
             **boot.lexical_hints(raw)}
        report={**identity,"status":"ORIGINAL_SYSTEM_ROOT_RC_CANDIDATES_ONLY",
                "main_rc_sha256":main["sha256"],"ramdisk_root_import_absence_verified":True,
                "root_system_member_retained":True,"effective_root_import_verified":False,
                "import_closure_verified":False,"original_boot_script_parsed_verified":False,"safe_to_flash":False,
                "candidates":{p:row if p==boot.ROOT_IMPORT else {"status":"ABSENT_AT_SELECTED_PATH"}
                              for p in boot.ROOT_ENV_CANDIDATES}}
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name,data in (("candidate-0.rc",raw),("candidate-0.rc.xattr",label)):
                dest=root/name
                dest.write_bytes(data)
                dest.chmod(0o400)
            self.assertEqual(boot.root_env_archive_input(report,root,main,identity),raw)
            for bad in ({**report,"root_system_member_retained":False},
                        {**report,"effective_root_import_verified":True},
                        {**report,"candidates":{**report["candidates"],boot.ROOT_IMPORT:{**row,"sha256":"f"*64}}}):
                with self.assertRaises(ValueError):
                    boot.root_env_archive_input(bad,root,main,identity)

    def test_root_env_marker_after_alias_before_heartbeat(self):
        from r800_wear51_boot_defaults import verify_root_env_marker
        from r800_qemu_user_init import HEARTBEAT_PREFIX
        alias=b"r800-zygote-rc: alias=PASS same-inode=1 bytes=392 label=PASS enforcing=1"
        marker=b"r800-root-env: path=/init.environ.rc bytes=621 label=rootfs mode=0644 enforcing=1 PASS"
        verify_root_env_marker([alias,marker])
        for bad in ([alias],[marker,alias],[alias,marker,marker],
                    [alias,HEARTBEAT_PREFIX+b"1",marker],[alias,marker.replace(b"621",b"620")]):
            with self.assertRaises(ValueError):
                verify_root_env_marker(bad)


    def test_hardware_rc_filename_inventory_does_not_infer_board(self):
        listing={"status":"DIRECTORY_OBSERVED","entries":{
            "init.environ.rc":{"inode":1,"type":"regular","bytes":621},
            "init.exynos.rc":{"inode":2,"type":"regular","bytes":200},
            "init.board.rc":{"inode":3,"type":"symlink","bytes":12},
            "init.rc":{"inode":4,"type":"regular","bytes":100},
            "unrelated.rc":{"inode":5,"type":"regular","bytes":50}}}
        rows=boot.hardware_rc_names(listing)
        self.assertEqual(set(rows),{"init.exynos.rc","init.board.rc"})
        self.assertEqual(rows["init.exynos.rc"]["filename_suffix"],"exynos")
        self.assertEqual(rows["init.board.rc"]["type"],"symlink")
        self.assertEqual(boot.hardware_rc_names({"status":"NOT_FOUND","entries":{}}),{})
        with self.assertRaises(ValueError):
            boot.hardware_rc_names({"status":"NOT_FOUND","entries":listing["entries"]})


    def test_hardware_rc_dependency_hints_are_literal_only(self):
        raw=(b"on boot\n"
             b"    write /sys/devices/platform/foo/enable 1\n"
             b"    chmod 0660 /dev/example\n"
             b"    insmod /vendor/lib/modules/example.ko\n"
             b"    write /sys/devices/platform/foo/enable 0 # /dev/comment\n"
             b"    write /sys/\${ro.hardware}/node 1\n"
             b"    write /sys/../invalid 1\n"
             b"    exec /vendor/bin/helper\n"
             b"    write /sys/continued \\\n"
             b"        /dev/continuation\n")
        report=boot.hardware_rc_dependency_hints(raw.replace(b"\\$",b"$"))
        self.assertEqual(report["literal_path_candidates"],{
            "device":["/dev/example"],"sysfs":["/sys/devices/platform/foo/enable"],
            "module":["/vendor/lib/modules/example.ko"],"other":["/vendor/bin/helper"]})
        self.assertEqual(report["unresolved_path_or_continuation_count"],4)
        self.assertTrue(report["lexical_dependency_hints_only"])
        for key in ("runtime_dependencies_verified","hardware_compatible_verified","commands_executed"):
            self.assertIs(report[key],False)

    def test_hardware_rc_dependency_hints_reject_invalid_bytes(self):
        for raw in (b"",b"\0",b"\xff"):
            with self.assertRaises(ValueError):
                boot.hardware_rc_dependency_hints(raw)


    def test_hardware_rc_target_hints_distinguish_cpu_and_dt_conflicts(self):
        raw=(b"on boot\n"
             b"    write /sys/devices/system/cpu/cpu4/cpufreq/scaling_governor x\n"
             b"    write /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor x\n"
             b"    write /sys/devices/platform/148b0000.decon_f/ttw_disable 1\n"
             b"    write /sys/devices/platform/148b0000.other/x 1\n"
             b"    write /sys/class/nanohub/nanohub_comms/time_sync 1\n")
        dts=b"/ {\n cpu@0 {\n };\n cpu@1 {\n };\n decon_f@0x148B0000 {\n };\n};\n"
        cfg=(b"CONFIG_NR_CPUS=2\n# CONFIG_NANOHUB is not set\n"
             b"# CONFIG_PIXEL_WATCH_NANOHUB is not set\nCONFIG_SENSORS_SSP=y\n")
        dependencies=boot.hardware_rc_dependency_hints(raw)
        result=boot.hardware_rc_target_hints(dependencies,dts,cfg)
        observations=result["observations"]
        self.assertEqual(result["cpu_node_ids"],[0,1])
        self.assertEqual(result["configured_cpu_limit"],2)
        self.assertEqual(observations["/sys/devices/system/cpu/cpu4/cpufreq/scaling_governor"]["status"],
                         "CPU_INDEX_OUTSIDE_TARGET_LIMIT")
        self.assertEqual(observations["/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"]["status"],
                         "CPU_NODE_TEXT_MATCH")
        self.assertEqual(observations["/sys/devices/platform/148b0000.decon_f/ttw_disable"]["status"],
                         "DT_NODE_NAME_ADDRESS_TEXT_MATCH")
        self.assertEqual(observations["/sys/devices/platform/148b0000.other/x"]["status"],
                         "DT_ADDRESS_ONLY_TEXT_MATCH")
        self.assertEqual(observations["/sys/class/nanohub/nanohub_comms/time_sync"]["config_hints"]["CONFIG_NANOHUB"],"n")
        for key in ("runtime_sysfs_verified","hardware_compatible_verified","commands_executed","safe_to_flash"):
            self.assertIs(result[key],False)
        with self.assertRaises(ValueError):
            boot.hardware_rc_target_hints({**dependencies,"commands_executed":True},dts,cfg)
        with self.assertRaises(ValueError):
            boot.hardware_rc_target_hints(dependencies,dts,cfg+b"CONFIG_NR_CPUS=4\n")
