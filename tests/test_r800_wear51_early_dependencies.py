import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_early_dependencies as e


class EarlyDependenciesTests(unittest.TestCase):
    def test_scoped_service_candidates(self):
        raw=b"service apexd-bootstrap /system/bin/apexd --bootstrap\n    disabled\nservice other /system/bin/other\nservice ueventd /system/bin/ueventd\n"
        self.assertEqual([x["name"] for x in e.service_candidates(raw)],["apexd-bootstrap","ueventd"])
        self.assertEqual(e.service_candidates(b"# service apexd /system/bin/apexd\n"),[])

    def test_correlation_rejects_mismatched_head(self):
        with self.assertRaises(ValueError):
            e.correlate({"source_sha":"a"},{"source_sha":"b"},{},{},"a")


    def test_exact_inode_is_not_directory_enumeration(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        with patch.object(e,"command",return_value=SimpleNamespace(
                stdout="Inode: 42   Type: regular    Mode:  0755\nUser: 0 Group: 0 Size: 1048576\n",
                stderr="")) as call:
            row=e.exact_inode("debugfs","image","/system/bin/apexd")
            self.assertEqual(row,{"status":"EXACT_INODE_OBSERVED","inode":42,
                                  "type":"regular","bytes":1048576})
            call.assert_called_once_with("debugfs","image","stat /system/bin/apexd")
        with patch.object(e,"command",return_value=SimpleNamespace(stdout="",stderr="File not found")):
            self.assertEqual(e.exact_inode("debugfs","image","/system/bin/apexd")["status"],
                             "ABSENT_AT_SELECTED_PATH")
        with patch.object(e,"command",return_value=SimpleNamespace(stdout="",stderr="unknown error")):
            with self.assertRaises(ValueError):
                e.exact_inode("debugfs","image","/system/bin/apexd")

    def test_binary_inventory_uses_only_fixed_paths(self):
        from unittest.mock import patch
        empty={"status":"DIRECTORY_OBSERVED","entries":{}}
        parent={"status":"EXACT_INODE_OBSERVED","inode":42,"type":"directory","bytes":4096}
        absent={"status":"ABSENT_AT_SELECTED_PATH"}
        def inode(tool,image,path):
            return parent if path in ("/system/bin","/bin") else absent
        with patch.object(e,"list_directory",return_value=empty) as listing, \
                patch.object(e,"exact_inode",side_effect=inode) as exact:
            result=e.inspect_system_members("debugfs","image",None)
            self.assertEqual([x.args[2] for x in listing.call_args_list],list(e.RC_DIRS))
            self.assertEqual(exact.call_count,8)
            self.assertEqual(len(result["executables"]),6)
            self.assertFalse(result["apex_activated"])
            self.assertFalse(result["safe_to_flash"])


    def test_direct_candidates_are_bounded_and_do_not_follow_non_directories(self):
        from unittest.mock import patch
        directory={"status":"EXACT_INODE_OBSERVED","type":"directory","inode":42,"bytes":4096}
        symlink={"status":"EXACT_INODE_OBSERVED","type":"symlink","inode":43,"bytes":10}
        absent={"status":"ABSENT_AT_SELECTED_PATH"}
        def inode(tool,image,path):
            if path in ("/system/lib","/system/bin","/system/bin/bootstrap"):
                return directory
            if path=="/lib":
                return symlink
            return absent
        with patch.object(e,"exact_inode",side_effect=inode) as exact:
            result=e.inspect_apexd_direct_candidates("debugfs","image",["libc.so","libbinder.so"])
            self.assertEqual(set(result["libraries"]),{"libc.so","libbinder.so"})
            self.assertEqual(result["libraries"]["libc.so"]["/system/lib/libc.so"],absent)
            self.assertEqual(result["libraries"]["libc.so"]["/lib/libc.so"]["status"],
                             "PARENT_NOT_DIRECT_DIRECTORY")
            self.assertEqual(result["linkerconfig_bootstrap_candidate"],absent)
            self.assertFalse(result["dependency_closure_verified"])
            self.assertFalse(result["safe_to_flash"])
            paths=[call.args[2] for call in exact.call_args_list]
            self.assertNotIn("/lib/libc.so",paths)
            self.assertNotIn("/lib/bootstrap",paths)
            self.assertIn("/system/bin/bootstrap/linkerconfig",paths)

    def test_direct_candidate_input_rejects_malformed_names(self):
        from unittest.mock import patch
        for invalid in ([],["../libc.so"],["libc.so","libc.so"],["libcXso"],
                        ["libc.so;stat /etc"],["lib%d.so"%i for i in range(65)]):
            with patch.object(e,"exact_inode") as exact:
                with self.assertRaises(ValueError):
                    e.inspect_apexd_direct_candidates("debugfs","image",invalid)
                exact.assert_not_called()


    def test_direct_provider_elf_inventory_is_not_dependency_closure(self):
        from unittest.mock import patch
        roots=("/system/lib","/lib","/system/lib/bootstrap","/lib/bootstrap")
        raw=b"original ELF fixture"
        entry={"status":"EXACT_INODE_OBSERVED","type":"regular","inode":42,"bytes":len(raw)}
        absent={"status":"ABSENT_AT_SELECTED_PATH"}
        libraries={name:{root+"/"+name:absent for root in roots}
                   for name in ("libbinder.so","libc.so")}
        libraries["libbinder.so"]["/system/lib/libbinder.so"]=entry
        libraries["libc.so"]["/system/lib/libc.so"]={**entry,"type":"symlink"}
        candidates={"status":"ORIGINAL_APEXD_DIRECT_INODE_CANDIDATES_ONLY",
                    "safe_to_flash":False,"libraries":libraries}
        elf={"abi":"arm","elf_type":"ET_DYN","soname":"libbinder.so",
             "needed":["libc.so","libbase.so"],"custom_search_path":False}
        with patch.object(e,"exact_inode",return_value=entry), \
                patch.object(e,"ext4_member",return_value=raw) as extract, \
                patch.object(e,"read_original_xattr",return_value=("u:object_r:system_lib_file:s0",b"context")), \
                patch.object(e,"inspect_elf",return_value=elf):
            result=e.inspect_direct_provider_elfs("debugfs","image",None,candidates)
            self.assertEqual(result["arm32_soname_candidate_names"],["libbinder.so"])
            self.assertEqual(result["direct_names_without_matching_elf"],["libc.so"])
            self.assertEqual(result["additional_needed_names"],["libbase.so"])
            self.assertFalse(result["dependency_closure_verified"])
            self.assertFalse(result["safe_to_flash"])
            extract.assert_called_once_with("debugfs","image","/system/lib/libbinder.so",e.MAX_BINARY,None)

    def test_direct_provider_rejects_changed_inode_and_unsafe_path(self):
        from unittest.mock import patch
        roots=("/system/lib","/lib","/system/lib/bootstrap","/lib/bootstrap")
        absent={"status":"ABSENT_AT_SELECTED_PATH"}
        options={root+"/libc.so":absent for root in roots}
        options["/system/lib/libc.so"]={"status":"EXACT_INODE_OBSERVED","type":"regular","inode":42,"bytes":10}
        candidates={"status":"ORIGINAL_APEXD_DIRECT_INODE_CANDIDATES_ONLY",
                    "safe_to_flash":False,"libraries":{"libc.so":options}}
        with patch.object(e,"exact_inode",return_value=absent), \
                patch.object(e,"ext4_member") as extract:
            with self.assertRaises(ValueError):
                e.inspect_direct_provider_elfs("debugfs","image",None,candidates)
            extract.assert_not_called()
        options["/vendor/lib/libc.so"]=absent
        with self.assertRaises(ValueError):
            e.inspect_direct_provider_elfs("debugfs","image",None,candidates)


    def test_transitive_waves_handle_cycles_and_keep_unresolved_names(self):
        from unittest.mock import patch
        direct={"status":"ORIGINAL_APEXD_DIRECT_PROVIDER_ELFS_STATIC_ONLY",
                "dependency_closure_verified":False,"safe_to_flash":False,
                "libraries":{"liba.so":{}}, "arm32_soname_candidate_names":["liba.so"],
                "additional_needed_names":["libb.so"],"bytes_inspected":10}
        def providers(tool,image,scratch,candidates):
            names=candidates["names"]
            return {"libraries":{n:{} for n in names},
                    "arm32_soname_candidate_names":names if names==["libb.so"] else [],
                    "additional_needed_names":["liba.so","ld-android.so"] if names==["libb.so"] else [],
                    "bytes_inspected":5}
        with patch.object(e,"inspect_apexd_direct_candidates",
                          side_effect=lambda t,i,n:{"names":n}), \
                patch.object(e,"inspect_direct_provider_elfs",side_effect=providers):
            graph=e.inspect_transitive_candidates("debugfs","image",None,direct)
        self.assertEqual(graph["inspected_names"],["ld-android.so","liba.so","libb.so"])
        self.assertEqual(graph["names_without_system_candidate"],["ld-android.so"])
        self.assertEqual(graph["uninspected_frontier"],[])
        self.assertEqual(len(graph["waves"]),2)
        self.assertFalse(graph["dependency_closure_verified"])

    def test_runtime_bootstrap_correlation_does_not_claim_namespace_resolution(self):
        source="a"*40
        pin="b"*64
        graph={"status":"ORIGINAL_APEXD_TRANSITIVE_CANDIDATES_STATIC_ONLY",
               "safe_to_flash":False,"dependency_closure_verified":False,
               "system_candidate_names":["libc.so"],"names_without_system_candidate":["ld-android.so"],
               "uninspected_frontier":[]}
        system={"source_sha":source,"image_sha256":pin,"partition":"system","safe_to_flash":False,
                "early_boot_dependency_inventory":{"executables":{"/system/bin/apexd":{
                    "transitive_candidates":graph}}}}
        elf={"status":"OBSERVED","kind":"ELF_STATIC_ONLY","abi":"arm","elf_type":"ET_DYN",
             "sha256":"c"*64}
        runtime={"source_sha":source,"system_sha256":pin,
                 "status":"WEAR51_MINIMAL_ARM32_RUNTIME_STATIC_ONLY","safe_to_flash":False,
                 "apex_activation_verified":False,"modules":{"com.android.runtime":{
                     "status":"SELECTED_APEX_MEMBERS_STATIC_ONLY","package_sha256":"d"*64,
                     "members":{"/bin/linker":{**elf,"soname":"ld-android.so"},
                                "/bin/linkerconfig":{**elf,"soname":None,"needed":["libc.so","libm.so"]}}}}}
        result=e.correlate_runtime_bootstrap(system,runtime,source)
        self.assertEqual(result["names_without_system_or_linker_candidate"],[])
        self.assertEqual(result["linkerconfig_names_without_system_or_linker_candidate"],["libm.so"])
        self.assertFalse(result["namespace_resolution_verified"])
        self.assertFalse(result["apex_activated"])
        with self.assertRaises(ValueError):
            e.correlate_runtime_bootstrap(system,{**runtime,"source_sha":"e"*40},source)


    def test_bootstrap_manifest_distinguishes_linker_and_bionic_aliases(self):
        from unittest.mock import patch
        names=set(e.BOOTSTRAP_BIONIC)|{"ld-android.so"}
        providers={}
        members={}
        for name in sorted(names):
            bootstrap=name in e.BOOTSTRAP_BIONIC
            path=("/system/lib/bootstrap/" if bootstrap else "/system/lib/")+name
            row={"arm32_soname_matches":True,"soname":name,"abi":"arm",
                 "elf_type":"ET_DYN","custom_search_path":False,"needed":[],
                 "bytes":20,"sha256":"a"*64,"context":
                 "u:object_r:"+("system_bootstrap_lib_file" if bootstrap else "system_lib_file")+":s0"}
            providers[name]={path:row}
            if bootstrap:
                members["/lib/bionic/"+name]={**row,"status":"OBSERVED"}
        members["/bin/linker"]={"bytes":30,"sha256":"b"*64}
        members["/bin/linkerconfig"]={"bytes":40,"sha256":"c"*64}
        graph={"names_without_system_candidate":[],"waves":[],"inspected_names":sorted(names),
               "system_candidate_names":sorted(names)}
        exe={"transitive_candidates":graph,"direct_provider_elfs":{"libraries":providers},
             "static_linkage":{"needed":sorted(names)},"context":"u:object_r:apexd_exec:s0",
             "bytes":50,"sha256":"d"*64}
        rc={"path":"/system/etc/init/apexd.rc","context":"u:object_r:system_file:s0",
            "bytes":60,"sha256":"e"*64,
            "services":[{"name":"apexd-bootstrap","executable":"/system/bin/apexd"}]}
        system={"early_boot_dependency_inventory":{"executables":{"/system/bin/apexd":exe},
                "service_candidates":[rc]}}
        runtime={"modules":{"com.android.runtime":{"members":members}}}
        review={"names_without_system_or_linker_candidate":[],
                "linkerconfig_names_without_system_or_linker_candidate":[],
                "uninspected_frontier":[],"system_sha256":"f"*64,"runtime_apex_sha256":"1"*64}
        with patch.object(e,"correlate_runtime_bootstrap",return_value=review):
            result=e.build_bootstrap_manifest(system,runtime,"a"*40)
            self.assertEqual(result["system_library_count"],5)
            self.assertEqual(result["bionic_byte_identity_count"],4)
            self.assertEqual(len(result["members"]),13)
            self.assertFalse(result["payload_staged"])
            self.assertFalse(result["safe_to_flash"])
            members["/lib/bionic/libc.so"]["sha256"]="9"*64
            with self.assertRaises(ValueError):
                e.build_bootstrap_manifest(system,runtime,"a"*40)
            members["/lib/bionic/libc.so"]["sha256"]="a"*64
            members["/bin/linker"]["sha256"]="a"*64
            with self.assertRaises(ValueError):
                e.build_bootstrap_manifest(system,runtime,"a"*40)


    def test_bootstrap_member_identity_rejects_changed_bytes_and_labels(self):
        raw=b"original bootstrap member"
        label=b"u:object_r:system_lib_file:s0\0"
        row={"bytes":len(raw),"sha256":e.sha(raw),"context":label[:-1].decode(),
             "xattr_sha256":e.sha(label)}
        e.verify_bootstrap_member(row,raw,row["context"],label)
        for bad in (b"wrong",None):
            with self.assertRaises(ValueError):
                e.verify_bootstrap_member(row,bad,row["context"],label)
        with self.assertRaises(ValueError):
            e.verify_bootstrap_member(row,raw,"u:object_r:other_file:s0",b"u:object_r:other_file:s0\0")
        with self.assertRaises(ValueError):
            e.verify_bootstrap_member(row,raw,row["context"],label[:-1])
        unpinned={**row,"context":None,"xattr_sha256":None}
        e.verify_bootstrap_member(unpinned,raw,row["context"],label)
        with self.assertRaises(ValueError):
            e.verify_bootstrap_member(unpinned,raw,"invalid",b"invalid")


    def test_bootstrap_transport_rejects_executable_mode_and_missing_members(self):
        members={"/system/lib/lib%d.so"%i:{"bytes":52,"mode":0o444,"sha256":"a"*64}
                 for i in range(35)}
        report={"status":"PRIVATE_APEX_BOOTSTRAP_NONEXEC_EXT4_READBACK_ONLY",
                "safe_to_flash":False,"guest_mounted":False,
                "all_member_bytes_readback_verified":True,"all_member_xattrs_readback_verified":True,
                "image_bytes":128*1024**2,"member_count":35,"members":members}
        self.assertEqual(len(e.bootstrap_transport_manifest(report).splitlines()),35)
        members["/system/lib/lib0.so"]["mode"]=0o555
        with self.assertRaises(ValueError):
            e.bootstrap_transport_manifest(report)
        members["/system/lib/lib0.so"]["mode"]=0o444
        del members["/system/lib/lib0.so"]
        with self.assertRaises(ValueError):
            e.bootstrap_transport_manifest(report)


    def test_bootstrap_directory_origins_preserve_mount_boundary(self):
        members={"/system/bin/apexd":{},
                 "/apex/com.android.runtime/bin/linkerconfig":{},
                 "/apex/com.android.runtime/lib/bionic/libc.so":{}}
        dirs=e.bootstrap_directory_origins(members)
        self.assertEqual(dirs["/"],("system","/"))
        self.assertEqual(dirs["/apex"],("system","/apex"))
        self.assertEqual(dirs["/apex/com.android.runtime"],("com.android.runtime","/"))
        self.assertEqual(dirs["/apex/com.android.runtime/lib/bionic"],("com.android.runtime","/lib/bionic"))
        self.assertEqual(dirs["/system/bin"],("system","/system/bin"))
        for bad in ("/system/../bin/apexd","/system//bin/apexd","/vendor/bin/apexd",
                    "/apex/com.android.art/bin/dex2oat","/system/bin"):
            with self.assertRaises(ValueError):
                e.bootstrap_directory_origins({**members,bad:{}})


    def test_bootstrap_policy_manifest_rejects_missing_directory_and_wrong_origin(self):
        from unittest.mock import patch
        members={"/system/bin/apexd":{"bytes":52,"mode":0o444,"context":"u:object_r:apexd_exec:s0",
                 "xattr_sha256":"a"*64},
                 "/apex/com.android.runtime/bin/linker":{"bytes":52,"mode":0o444,
                 "context":"u:object_r:system_linker_exec:s0","xattr_sha256":"b"*64}}
        dirs={p:{"origin":o,"source_path":r,"mode":0o755,
                 "context":"u:object_r:system_file:s0","xattr_sha256":"c"*64}
              for p,(o,r) in e.bootstrap_directory_origins(members).items()}
        report={"members":members,"directories":dirs,"directory_count":len(dirs),
                "directory_labels_verified":True}
        with patch.object(e,"bootstrap_transport_manifest",return_value=b""):
            raw=e.bootstrap_policy_manifest(report)
            self.assertIn(b"/apex/com.android.runtime/bin/linker u:object_r:system_linker_exec:s0 52 0444\n",raw)
            self.assertFalse(any(line.startswith(b"/ ") for line in raw.splitlines()))
            dirs["/apex/com.android.runtime"]["origin"]="system"
            with self.assertRaises(ValueError):
                e.bootstrap_policy_manifest(report)
            dirs["/apex/com.android.runtime"]["origin"]="com.android.runtime"
            del dirs["/apex"]
            with self.assertRaises(ValueError):
                e.bootstrap_policy_manifest(report)


    def test_bootstrap_service_stanza_observes_original_options(self):
        raw=(b"service apexd /system/bin/apexd\n    class core\n"
             b"# comment\nservice apexd-bootstrap /system/bin/apexd --bootstrap\n"
             b"    disabled\n    oneshot\n    user root\n"
             b"service other /system/bin/other\n    disabled\n")
        row=e.bootstrap_service_definition(raw)
        self.assertEqual(row["declaration"],"service apexd-bootstrap /system/bin/apexd --bootstrap")
        self.assertEqual(row["options"],["disabled","oneshot","user root"])
        self.assertFalse(row["service_registered"])
        for bad in (b"",b"service apexd /system/bin/apexd\n",
                    b"service apexd-bootstrap /system/bin/other\n",b"\0"):
            with self.assertRaises(ValueError):
                e.bootstrap_service_definition(bad)

    def test_original_interpreter_observation_does_not_follow_parent_alias(self):
        from unittest.mock import patch
        from r800_wear51_sm_system import elf_interpreter
        import r800_wear51_sm_system as sm
        with patch.object(sm,"elf_interpreter",return_value="/system/bin/bootstrap/linker"), \
                patch.object(e,"exact_inode",return_value={"type":"symlink"}) as inode, \
                patch.object(e,"ext4_member") as extract:
            row=e.inspect_original_interpreter("debugfs","image",None,b"fixture")
        self.assertEqual(row["status"],"PARENT_NOT_DIRECT_DIRECTORY")
        self.assertFalse(row["runtime_mapping_verified"])
        inode.assert_called_once_with("debugfs","image","/system")
        extract.assert_not_called()


    def test_apexd_linker_list_rejects_unstaged_provider_and_service_arguments(self):
        from r800_wear51_art_probe import evaluate_case,run_case
        linker="/system/bin/bootstrap/linker"
        libc="/system/lib/bootstrap/libc.so"
        staged={linker:"a"*64,libc:"b"*64}
        output="libc.so => "+libc+" (0x1234)\n"
        status,marker,paths=evaluate_case("apexd-bootstrap-linker-list",0,output,"",[],False,False,staged)
        self.assertEqual(status,"MARKER_PASS")
        self.assertTrue(marker)
        self.assertEqual(paths,[libc])
        status,_,_=evaluate_case("apexd-bootstrap-linker-list",0,
            "libc.so => /tmp/libc.so (0x1234)\n","",[],False,False,staged)
        self.assertEqual(status,"REVIEW_REQUIRED")
        with self.assertRaises(ValueError):
            run_case(None,None,None,None,"apexd-bootstrap-linker-list",
                     ["/system/bin/apexd","--bootstrap"],staged)


    def test_apexd_execution_member_set_requires_exact_linker_list_and_omission(self):
        from unittest.mock import patch
        source="a"*40
        def row(path,pin="b"*64):
            return {"origin":"system","source_path":path,"bytes":52,"sha256":pin,
                    "context":"u:object_r:system_lib_file:s0","xattr_sha256":"c"*64,"mode":0o444}
        libs={f"/system/lib/lib{i}.so":row(f"/system/lib/lib{i}.so") for i in range(26)}
        exe=row(e.APEXD_EXEC)
        exe["context"]="u:object_r:apexd_exec:s0"
        linker={**row(e.APEXD_INTERP,"d"*64),"type":"regular","abi":"arm",
                "soname":"ld-android.so","context":"u:object_r:system_linker_exec:s0"}
        stub=row(e.APEXD_STUB,"e"*64)
        members={**libs,e.APEXD_EXEC:exe,e.APEXD_STUB:stub}
        staged={p:r["sha256"] for p,r in {**libs,e.APEXD_EXEC:exe,e.APEXD_INTERP:linker}.items()}
        link={"status":"ORIGINAL_APEXD_BOOTSTRAP_LINKER_LIST_ONLY",
              "arguments":[e.APEXD_INTERP,"--list",e.APEXD_EXEC],
              "case":{"status":"MARKER_PASS","exit_code":0,"resolved_paths":sorted(libs)},
              "missing_explicit_sonames":[],"missing_libc_control_verified":True,
              "apexd_main_executed":False,"safe_to_flash":False,"staged_sha256":staged,
              "original_linker_sha256":linker["sha256"],
              "omitted_system_ld_android_sha256":stub["sha256"]}
        control={"source_sha":source,"safe_to_flash":False,"factory_sha256":"f"*64,
                 "system_sha256":"1"*64,"status":"PRIVATE_APEX_BOOTSTRAP_NONEXEC_EXT4_READBACK_ONLY",
                 "directory_labels_verified":True,"members":members,"bootstrap_linker_list":link}
        system={"source_sha":source,"safe_to_flash":False,"factory_sha256":"f"*64,"image_sha256":"1"*64,
                "early_boot_dependency_inventory":{"executables":{e.APEXD_EXEC:{
                    "sha256":exe["sha256"],"interpreter":{"path":e.APEXD_INTERP,"inode":linker}}}}}
        with patch.object(e,"bootstrap_transport_manifest",return_value=b""):
            rows=e.apexd_execution_members(system,control,source)
            self.assertEqual(len(rows),28)
            self.assertNotIn(e.APEXD_STUB,rows)
            self.assertEqual({p for p,r in rows.items() if r["mode"]==0o555},{e.APEXD_EXEC,e.APEXD_INTERP})
            self.assertEqual(members[e.APEXD_EXEC]["mode"],0o444)
            link["missing_libc_control_verified"]=False
            with self.assertRaises(ValueError):
                e.apexd_execution_members(system,control,source)
            link["missing_libc_control_verified"]=True
            staged[e.APEXD_INTERP]="0"*64
            with self.assertRaises(ValueError):
                e.apexd_execution_members(system,control,source)


    def test_apexd_execution_observation_does_not_infer_main_or_activation(self):
        from unittest.mock import patch
        from r800_wear51_policy_boot import TRANSITION_MARKERS
        from r800_qemu_user_init import EXPECTED
        mount=b"r800-apexd-exec: mount=PASS block-ro=1 backing-noexec=1 backing-nosuid=1 system-ro=1 system-nodev=1 same-inode=1"
        fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
        end=b"r800-apexd-exec: observation-complete enforcing=1"
        report={"members":{e.APEXD_EXEC:{"bytes":52}}}
        manifest=f"{e.APEXD_EXEC} u:object_r:apexd_exec:s0 52 0555\n".encode()
        label=f"r800-init-policy: path={e.APEXD_EXEC} label=PASS bytes=52".encode()
        labels_end=b"r800-init-policy: PASS labels=1 files=28 bytes=52 domain=init enforcing=1"
        nodes=b"r800-apexd-devices: nodes=PASS null=1 urandom=1"
        null=b"r800-apexd-devices: null-label=PASS mode=0666"
        pid=b"r800-apexd-devices: child-pid=29"
        prefix=[EXPECTED.rstrip(b"\n"),mount,nodes,*TRANSITION_MARKERS,label,labels_end,null,fork,pid]
        with patch.object(e,"apexd_execution_policy_manifest",return_value=manifest), \
             patch("r800_wear51_policy_boot.inspect_init_transition",return_value={"init_domain_entered":True}):
            def observe(event,audit=()):
                return e.inspect_apexd_execution(b"\n".join(prefix+list(audit)+[event,end])+b"\n",report)
            row=observe(b"r800-apexd-exec: result ready=1 setup_errno=0 exec_errno=0 domain=1 exit=1 signal=0 timeout=0")
            self.assertTrue(row["runtime_transition_verified"])
            self.assertFalse(row["apexd_main_executed_verified"])
            self.assertFalse(row["apex_activated"])
            row=observe(b"r800-apexd-exec: result ready=1 setup_errno=0 exec_errno=13 domain=0 exit=126 signal=0 timeout=0")
            self.assertFalse(row["runtime_transition_verified"])
            self.assertEqual(row["exec_errno"],13)
            with self.assertRaises(ValueError):
                observe(b"r800-apexd-exec: result ready=1 setup_errno=0 exec_errno=13 domain=1 exit=126 signal=0 timeout=0")

            audit=b'audit: type=1400 audit(0.432:6): avc: denied { use } for pid=29 comm="apexd" scontext=u:r:apexd:s0 tcontext=u:r:kernel:s0 tclass=fd permissive=0'
            event=b"r800-apexd-exec: result ready=1 setup_errno=0 exec_errno=0 domain=0 exit=-1 signal=6 timeout=0"
            row=observe(event,[audit])
            self.assertTrue(row["runtime_transition_verified"])
            self.assertEqual(row["domain_evidence_method"],"kernel-avc-same-child")
            self.assertFalse(row["apexd_main_executed_verified"])
            self.assertFalse(observe(event,[audit.replace(b"pid=29",b"pid=30")])["runtime_transition_verified"])
            self.assertFalse(observe(event,[audit.replace(b"permissive=0",b"permissive=1")])["runtime_transition_verified"])


    def test_original_apexd_progress_distinguishes_main_scan_and_activation(self):
        start=b"apexd: Started. subcommand = --bootstrap"
        roots=("/odm/apex","/vendor/apex","/product/apex","/system_ext/apex","/system/apex")
        rows=[start]
        for root in roots:
            rows.extend([f"apexd-bootstrap: Scanning {root} for pre-installed ApexFiles".encode(),
                         f"apexd-bootstrap: {root} does not exist. Skipping".encode()])
        count=b"apexd-bootstrap: Need to pre-allocate 0 loop devices for 0 APEX packages"
        result=e.observe_apexd_bootstrap_progress(rows+[count],True,0,0)
        self.assertTrue(result["apexd_main_executed_verified"])
        self.assertTrue(result["apex_scan_complete_observed"])
        self.assertEqual(result["preinstalled_apex_count_observed"],0)
        self.assertEqual(result["original_scan_missing_roots"],list(roots))
        self.assertFalse(result["apex_activation_verified"])
        self.assertFalse(e.observe_apexd_bootstrap_progress([count],True,0,0)["apexd_main_executed_verified"])
        self.assertIsNone(e.observe_apexd_bootstrap_progress([start],True,0,0)["preinstalled_apex_count_observed"])
        with self.assertRaises(ValueError):
            e.observe_apexd_bootstrap_progress(rows+[count],True,0,13)
        with self.assertRaises(ValueError):
            e.observe_apexd_bootstrap_progress([start,rows[3],count],True,0,0)
        with self.assertRaises(ValueError):
            e.observe_apexd_bootstrap_progress(rows+[count,count],True,0,0)


    def test_original_apexd_one_package_scan_is_not_activation(self):
        start=b"apexd: Started. subcommand = --bootstrap"
        roots=("/odm/apex","/vendor/apex","/product/apex","/system_ext/apex","/system/apex")
        rows=[start]
        for root in roots:
            rows.append(f"apexd-bootstrap: Scanning {root} for pre-installed ApexFiles".encode())
            if root!="/system/apex":
                rows.append(f"apexd-bootstrap: {root} does not exist. Skipping".encode())
        count=b"apexd-bootstrap: Need to pre-allocate 1 loop devices for 1 APEX packages"
        result=e.observe_apexd_bootstrap_progress(rows+[count],True,0,0)
        self.assertTrue(result["apexd_main_executed_verified"])
        self.assertTrue(result["apex_scan_complete_observed"])
        self.assertEqual(result["original_scan_roots"],list(roots))
        self.assertEqual(result["original_scan_missing_roots"],list(roots[:-1]))
        self.assertEqual(result["loop_preallocation_requested"],1)
        self.assertEqual(result["preinstalled_apex_count_observed"],1)
        self.assertFalse(result["apex_activation_verified"])
        partial=e.observe_apexd_bootstrap_progress(rows,True,0,0)
        self.assertFalse(partial["apex_scan_complete_observed"])
        self.assertIsNone(partial["preinstalled_apex_count_observed"])
        self.assertFalse(partial["apex_activation_verified"])
        with self.assertRaises(ValueError):
            e.observe_apexd_bootstrap_progress(rows[:-1]+[count],True,0,0)
        with self.assertRaises(ValueError):
            e.observe_apexd_bootstrap_progress(rows+[count],False,0,0)


    def test_apexd_loop_transport_requires_ordered_markers(self):
        before=b"r800-apexd-loop: devtmpfs=PASS control=10:237 loop0=7:0 loop1=7:1"
        mount=b"r800-apexd-exec: mount=PASS block-ro=1 backing-noexec=1 backing-nosuid=1 system-ro=1 system-nodev=1 same-inode=1"
        after=b"r800-apexd-loop: tmpfs=PASS loop-nodes-absent=1"
        fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
        rows=[before,mount,after,fork]
        result=e.inspect_apexd_loop_transport(b"\n".join(rows))
        self.assertTrue(result["loop_driver_registration_verified"])
        self.assertTrue(result["devtmpfs_loop_nodes_verified"])
        self.assertTrue(result["apexd_tmpfs_loop_nodes_absent_verified"])
        self.assertFalse(result["apexd_loop_access_verified"])
        self.assertFalse(result["loop_backing_attachment_verified"])
        for invalid in (rows[1:], [before,mount,fork,after], rows+[after],
                        [before.replace(b"10:237",b"10:238"),mount,after,fork]):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                e.inspect_apexd_loop_transport(b"\n".join(invalid))


    def test_loop_restoration_outcome_is_not_apex_activation(self):
        after=b"r800-apexd-loop: tmpfs=PASS loop-nodes-absent=1"
        fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
        marker=b"r800-apexd-loop-restore: ueventd-exit=0 enforcing=1"
        result=e.inspect_apexd_loop_restoration(b"\n".join([after,marker,fork]))
        self.assertTrue(result["loop_nodes_restored_verified"])
        self.assertTrue(result["loop_node_creation_domain_verified"])
        self.assertFalse(result["apexd_loop_access_verified"])
        self.assertFalse(result["loop_backing_attachment_verified"])
        failure=e.inspect_apexd_loop_restoration(b"\n".join([after,marker.replace(b"exit=0",b"exit=62"),fork]))
        self.assertEqual(failure["loop_ueventd_exit"],62)
        self.assertFalse(failure["loop_nodes_restored_verified"])
        for invalid in ([after,fork],[after,fork,marker],[after,marker,marker,fork],
                        [after,marker.replace(b"exit=0",b"exit=99"),fork],
                        [after,marker.replace(b"enforcing=1",b"enforcing=0"),fork]):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                e.inspect_apexd_loop_restoration(b"\n".join(invalid))


    def test_dm_transport_is_not_dm_runtime_or_apex_activation(self):
        before=b"r800-apexd-loop: devtmpfs=PASS control=10:237 loop0=7:0 loop1=7:1"
        dm=b"r800-apexd-dm: devtmpfs=PASS control=10:236 nodes=1"
        after=b"r800-apexd-loop: tmpfs=PASS loop-nodes-absent=1"
        missing=b"r800-apexd-dm: tmpfs=PASS dm-nodes-absent=1 apex-root-absent=1"
        fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
        rows=[before,dm,after,missing,fork]
        result=e.inspect_apexd_dm_transport(b"\n".join(rows))
        self.assertTrue(result["dm_driver_registration_verified"])
        self.assertEqual(result["dm_devtmpfs_paths"],["/dev/mapper/control"])
        self.assertTrue(result["dm_tmpfs_nodes_absent_verified"])
        self.assertTrue(result["apex_root_absent_verified"])
        self.assertFalse(result["device_mapper_runtime_verified"])
        self.assertFalse(result["dm_verity_runtime_verified"])
        for mask,paths in ((2,["/dev/device-mapper"]),(3,["/dev/mapper/control","/dev/device-mapper"])):
            result=e.inspect_apexd_dm_transport(b"\n".join([before,dm.replace(b"nodes=1",f"nodes={mask}".encode()),after,missing,fork]))
            self.assertEqual(result["dm_devtmpfs_paths"],paths)
        for invalid in ([before,after,missing,fork],[before,after,dm,missing,fork],
                        rows+[dm],[before,dm.replace(b"10:236",b"10:237"),after,missing,fork],
                        [before,dm.replace(b"nodes=1",b"nodes=0"),after,missing,fork]):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                e.inspect_apexd_dm_transport(b"\n".join(invalid))


    def test_dm_restoration_version_is_not_mapping_creation(self):
        loop=b"r800-apexd-loop-restore: ueventd-exit=0 enforcing=1"
        fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
        marker=b"r800-apexd-dm-restore: ueventd-exit=0 version-ok=1 version=4.39.0 apex-root-absent=1 enforcing=1"
        result=e.inspect_apexd_dm_restoration(b"\n".join([loop,marker,fork]))
        self.assertTrue(result["dm_node_restored_verified"])
        self.assertTrue(result["dm_version_ioctl_verified"])
        self.assertEqual(result["dm_version"],[4,39,0])
        self.assertFalse(result["dm_mapping_created_verified"])
        failure=marker.replace(b"version-ok=1 version=4.39.0",b"version-ok=0 version=0.0.0")
        result=e.inspect_apexd_dm_restoration(b"\n".join([loop,failure,fork]))
        self.assertTrue(result["dm_node_restored_verified"])
        self.assertFalse(result["device_mapper_runtime_verified"])
        self.assertIsNone(result["dm_version"])
        for bad in (marker.replace(b"ueventd-exit=0",b"ueventd-exit=60"),
                    marker.replace(b"4.39.0",b"3.39.0"),
                    marker.replace(b"4.39.0",b"4x39x0"),
                    marker.replace(b"enforcing=1",b"enforcing=0")):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                e.inspect_apexd_dm_restoration(b"\n".join([loop,bad,fork]))
        for rows in ([loop,fork],[loop,fork,marker],[loop,marker,marker,fork]):
            with self.assertRaises(ValueError):
                e.inspect_apexd_dm_restoration(b"\n".join(rows))


    def test_apex_root_observation_is_not_payload_activation(self):
        setup=b"r800-apexd-apex-root: setup-exit=0 errno=0 enforcing=1"
        fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
        end=b"r800-apexd-exec: observation-complete enforcing=1"
        post=b"r800-apexd-apex-root: post-root-label=1 child-state=1 errno=0 enforcing=1"
        rows=[setup,fork,end,post]
        result=e.inspect_apexd_apex_root(b"\n".join(rows))
        self.assertTrue(result["apex_root_prepared_verified"])
        self.assertTrue(result["versioned_mountpoint_created_observed"])
        self.assertEqual(result["versioned_mountpoint_state"],"directory_same_fs")
        self.assertFalse(result["runtime_apex_mount_verified"])
        result=e.inspect_apexd_apex_root(b"\n".join([setup,fork,end,post.replace(b"state=1",b"state=2")]))
        self.assertEqual(result["versioned_mountpoint_state"],"directory_different_fs")
        self.assertFalse(result["runtime_apex_mount_verified"])
        result=e.inspect_apexd_apex_root(b"\n".join([setup.replace(b"exit=0 errno=0",b"exit=3 errno=13"),fork,end,
            post.replace(b"label=1 child-state=1",b"label=0 child-state=0")]))
        self.assertFalse(result["apex_root_prepared_verified"])
        self.assertFalse(result["versioned_mountpoint_created_observed"])
        for bad in ([setup,fork,end],[setup,fork,post,end],rows+[post],
                    [setup.replace(b"errno=0",b"errno=13"),fork,end,post],
                    [setup,fork,end,post.replace(b"label=1",b"label=0")]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                e.inspect_apexd_apex_root(b"\n".join(bad))


    def test_mount_readback_requires_distinct_read_only_loop_ext4_and_exact_member_sizes(self):
        names=("libc.so","libdl.so","libdl_android.so","libm.so")
        expected={name:{"bytes":i+1,"sha256":"a"*64} for i,name in enumerate(names)}
        end=b"r800-apexd-exec: observation-complete enforcing=1"
        mount=b"r800-apexd-mount-readback: ext4=1 ro=1 loop=1 distinct=1"
        members=[f"r800-apexd-mount-readback: member={name} equal=1 bytes={i+1}".encode()
                 for i,name in enumerate(names)]
        done=b"r800-apexd-mount-readback: complete enforcing=1"
        rows=[end,mount,*members,done]
        result=e.inspect_apexd_mount_readback(b"\n".join(rows),expected)
        self.assertTrue(result["runtime_apex_mount_verified"])
        self.assertTrue(result["runtime_bionic_bytes_verified"])
        self.assertFalse(result["dm_verity_runtime_verified"])
        failed=members.copy()
        failed[0]=failed[0].replace(b"equal=1 bytes=1",b"equal=0 bytes=0")
        result=e.inspect_apexd_mount_readback(b"\n".join([end,mount,*failed,done]),expected)
        self.assertTrue(result["runtime_apex_mount_verified"])
        self.assertFalse(result["runtime_bionic_bytes_verified"])
        for bad in ([end,mount,*members[:-1],done],[end,mount,*reversed(members),done],
                    rows+[done],[end,mount.replace(b"ro=1",b"ro=0"),*members,done],
                    [end,mount,members[0].replace(b"bytes=1",b"bytes=2"),*members[1:],done]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                e.inspect_apexd_mount_readback(b"\n".join(bad),expected)


    def test_canonical_runtime_observation_requires_same_inode_and_original_size(self):
        expected={"linker":{"bytes":1583100,"sha256":"a"*64},
                  "linkerconfig":{"bytes":199492,"sha256":"b"*64}}
        end=b"r800-apexd-mount-readback: complete enforcing=1"
        alias=b"r800-apexd-canonical: alias-same-inode=1"
        linker=b"r800-apexd-canonical: member=linker arm32-dyn=1 same-inode=1 bytes=1583100"
        config=b"r800-apexd-canonical: member=linkerconfig arm32-dyn=1 same-inode=1 bytes=199492"
        done=b"r800-apexd-canonical: complete enforcing=1"
        rows=[end,alias,linker,config,done]
        result=e.inspect_apexd_canonical_runtime(b"\n".join(rows),expected)
        self.assertTrue(result["canonical_runtime_alias_verified"])
        self.assertTrue(result["canonical_runtime_arm32_members_verified"])
        self.assertFalse(result["runtime_linker_bytes_verified"])
        self.assertFalse(result["runtime_linker_executed"])
        self.assertFalse(result["linkerconfig_executed"])
        result=e.inspect_apexd_canonical_runtime(b"\n".join([end,alias,linker,
            config.replace(b"bytes=199492",b"bytes=199493"),done]),expected)
        self.assertFalse(result["canonical_runtime_arm32_members_verified"])
        for bad in ([end,alias,config,linker,done],rows+[done],
                    [end,alias.replace(b"inode=1",b"inode=0"),linker,config,done],
                    [end,alias,linker.replace(b"bytes=1583100",b"bytes=0"),config,done]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                e.inspect_apexd_canonical_runtime(b"\n".join(bad),expected)
