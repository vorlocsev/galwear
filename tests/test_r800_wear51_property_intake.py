import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_property_intake as m

class TestPropertyIntake(unittest.TestCase):
    def test_text_metadata_not_parser_acceptance(self):
        raw=b"# original fixture\nro.foo u:object_r:foo_prop:s0 exact string\nfoo. u:object_r:foo_prop:s0 prefix\n"
        row=m.property_text(raw)
        self.assertEqual(row["entries"],2)
        self.assertEqual(row["explicit_exact_entries"],1)
        self.assertEqual(row["explicit_prefix_entries"],1)
        self.assertFalse(row["android_parser_verified"])
        comments=m.property_text(b"# no product entries\n  # original license\n")
        self.assertEqual(comments["entries"],0)
        self.assertTrue(comments["comments_only"])
        for bad in (b"",b"x\0",b"foo wrong",b"   \n"):
            with self.assertRaises(ValueError):
                m.property_text(bad)

    def test_direct_candidates_are_not_namespace_selection(self):
        from unittest.mock import patch
        entry={"type":"regular","inode":5}
        with patch("r800_pixel_runtime_layout.list_directory",side_effect=[
                {"entries":{"libc.so":entry}},{"entries":{"libc.so":{"type":"symlink"}}}]), \
             patch.object(m,"ext4_member",return_value=b"fixture"), \
             patch.object(m,"classify",return_value={"abi":"arm","elf_type":"ET_DYN","soname":"libc.so"}):
            result=m.direct_dependencies(None,None,None,["libc.so","libmissing.so"])
        self.assertFalse(result["all_direct_regular_candidates_observed"])
        self.assertFalse(result["namespace_resolution_verified"])
        self.assertEqual(result["libraries"]["libc.so"]["/system/lib/bootstrap/libc.so"]["status"],
                         "ORIGINAL_ARM32_CANDIDATE_ONLY")
        self.assertEqual(result["libraries"]["libc.so"]["/system/lib/libc.so"]["status"],"REVIEW_REQUIRED")
        with self.assertRaises(ValueError):
            m.direct_dependencies(None,None,None,["../libc.so"])

    def test_recursive_graph_preserves_missing_and_duplicate_candidates(self):
        from unittest.mock import patch
        root="/system/bin/init"
        interp="/system/bin/bootstrap/linker"
        boot="/system/lib/bootstrap"
        system="/system/lib"
        data={root:b"init",interp:b"linker",boot+"/liba.so":b"a1",
              system+"/liba.so":b"a2",system+"/libb.so":b"b"}
        needed={b"init":["liba.so"],b"linker":[],
                b"a1":["ld-android.so"],b"a2":["libb.so"],b"b":["liba.so","libmissing.so"]}
        soname={b"init":None,b"linker":"ld-android.so",b"a1":"liba.so",b"a2":"liba.so",b"b":"libb.so"}
        def inspect(raw):
            return {"abi":"arm","elf_type":"ET_DYN","has_dynamic":True,
                    "custom_search_path":False,"soname":soname[raw],"needed":needed[raw]}
        def listing(tool,image,directory):
            return {"status":"DIRECTORY_OBSERVED","entries":{
                p.rsplit("/",1)[1]:{"type":"regular"} for p in data
                if p.rsplit("/",1)[0]==directory}}
        selected={"path":root,"bytes":4,"sha256":m.sha(b"init")}
        with patch("r800_pixel_runtime_layout.list_directory",side_effect=listing), \
             patch.object(m,"locate",return_value=(7,6)), \
             patch.object(m,"ext4_member",side_effect=lambda t,i,p,l,s:data.get(p)), \
             patch("r800_wear51_art_dependencies.inspect",side_effect=inspect):
            result=m.recursive_dependencies(None,None,None,selected,interp)
            self.assertEqual(result["status"],"REVIEW_REQUIRED")
            self.assertEqual(result["object_count"],5)
            self.assertEqual([e["needed"] for e in result["unresolved"]],["libmissing.so"])
            self.assertIn("liba.so",result["graph"]["ambiguous_names"])
            self.assertFalse(result["namespace_resolution_verified"])
            needed[b"b"]=["liba.so"]
            result=m.recursive_dependencies(None,None,None,selected,interp)
            self.assertEqual(result["status"],"ORIGINAL_INIT_RECURSIVE_CANDIDATES_ONLY")
            self.assertTrue(result["all_static_edges_have_candidate"])
            self.assertFalse(result["symbol_resolution_verified"])
            with self.assertRaises(ValueError):
                m.recursive_dependencies(None,None,None,{**selected,"sha256":"0"*64},interp)

    def test_init_linker_list_requires_original_paths(self):
        staged={"/system/lib/bootstrap/libc.so":"a","/system/bin/bootstrap/linker":"b"}
        out="libc.so => /system/lib/bootstrap/libc.so (0x1234)\nld-android.so => /system/bin/bootstrap/linker (0x2345)\n"
        self.assertEqual(m.evaluate_init_linker(0,out,"",[],False,False,staged)[0],"MARKER_PASS")
        for bad in ("",out.replace("/system/lib/bootstrap/libc.so","/host/libc.so"),
                    out.replace("libc.so =>","libm.so =>"),out+"libx.so => not found\n"):
            self.assertEqual(m.evaluate_init_linker(0,bad,"",[],False,False,staged)[0],"REVIEW_REQUIRED")
        self.assertEqual(m.evaluate_init_linker(0,out,"",[],True,False,staged)[0],"REVIEW_REQUIRED")

    def test_init_linker_transitive_list_requires_reachable_original_providers(self):
        init,linker=m.INIT_PATH,m.INIT_LINKER
        a,b,extra="/system/lib/liba.so","/system/lib/libb.so","/system/lib/extra.so"
        def obj(name,needed,digest):
            return {"soname":name,"needed":needed,"abi":"arm","sha256":digest*64}
        objects={init:obj(None,["liba.so"],"a"),linker:obj("ld-android.so",[],"b"),
                 a:obj("liba.so",["libb.so"],"c"),
                 b:obj("libb.so",["ld-android.so","liba.so"],"d"),
                 extra:obj("extra.so",[],"e")}
        def edge(consumer,name,provider):
            return {"kind":"DT_NEEDED","consumer":consumer,"needed":name,
                    "eligible_candidates":[provider],"candidate_sha256":{provider:objects[provider]["sha256"]}}
        graph={"roots":[init,linker],"review":[],"objects":objects,
               "edges":[edge(init,"liba.so",a),edge(a,"libb.so",b),
                        edge(b,"ld-android.so",linker),edge(b,"liba.so",a)]}
        report=m.audit_init_linker_closure(graph,[a,b])
        self.assertTrue(report["explicit_transitive_list_verified"])
        self.assertEqual(report["unreported_interpreter_sonames"],["ld-android.so"])
        self.assertEqual(report["verified_needed_edges"],3)
        for flag in ("namespace_resolution_verified","symbol_resolution_verified","android_init_started",
                     "property_service_ready_verified","safe_to_flash"):
            self.assertFalse(report[flag])
        self.assertEqual(m.audit_init_linker_closure(graph,[a])["missing_explicit_sonames"],["libb.so"])
        self.assertEqual(m.audit_init_linker_closure(graph,[a,b,extra])["status"],"REVIEW_REQUIRED")
        self.assertEqual(m.audit_init_linker_closure(graph,[a,b,linker])["unreported_interpreter_sonames"],[])
        for bad in ([a,b,a],[a,b,"/host/libb.so"],[init,a,b]):
            with self.assertRaises(ValueError):
                m.audit_init_linker_closure(graph,bad)
        graph["edges"][1]["candidate_sha256"][b]="0"*64
        with self.assertRaises(ValueError):
            m.audit_init_linker_closure(graph,[a,b])

    def test_missing_init_library_requires_specific_linker_error(self):
        # Actual stderr and logdw evidence from factory intake run 47569956804.
        message='CANNOT LINK EXECUTABLE "/system/bin/bootstrap/linker": library "libz.so" not found: needed by /system/lib/libext4_utils.so in namespace (default)'
        consumers=["/system/lib/libext4_utils.so","/system/lib/liblp.so"]
        record={"message":message,"priority":7,"tag":"linker"}
        case={"status":"REVIEW_REQUIRED","marker_observed":False,"exit_code":1,
              "timeout":False,"output_capped":False,
              "stdout_tail":"\tlinux-vdso.so.1 => [vdso] (0x41010000)\n",
              "stderr_tail":message+"\n","logdw_records":[record],"resolved_paths":[]}
        self.assertTrue(m.inspect_init_missing_library(case,"libz.so",consumers))
        self.assertTrue(m.inspect_init_missing_library({**case,"logdw_records":[]},"libz.so",consumers))
        self.assertFalse(m.inspect_init_missing_library(case,"libz.so",[]))
        self.assertFalse(m.inspect_init_missing_library(case,"libz.so",["/system/lib/liblp.so"]))
        for bad in ({"exit_code":0},{"exit_code":-11},{"timeout":True},{"output_capped":True},
                    {"status":"MARKER_PASS"},{"marker_observed":True},
                    {"resolved_paths":["/system/lib/libz.so"]},
                    {"stderr_tail":message.replace("libz.so","libc.so"),"logdw_records":[]},
                    {"stderr_tail":message.replace("/system/bin/bootstrap/linker","/system/bin/other"),"logdw_records":[]},
                    {"stderr_tail":message.replace("/system/lib/libext4_utils.so","/system/lib/libother.so"),"logdw_records":[]},
                    {"stderr_tail":message.replace("(default)","(other)"),"logdw_records":[]},
                    {"stderr_tail":message+"\nuncaught target signal 11"},
                    {"stderr_tail":"bwrap: sandbox failed","logdw_records":[]},
                    {"logdw_records":[{"message":message.replace("libz.so","libc.so")}]},
                    {"logdw_records":[{"message":message.replace("libext4_utils.so","liblp.so")}]}):
            self.assertFalse(m.inspect_init_missing_library({**case,**bad},"libz.so",consumers))

    def test_original_init_payload_manifest_excludes_unobserved_stub(self):
        from r800_wear51_init_payload import manifest
        init,linker=m.INIT_PATH,m.INIT_LINKER
        lib="/system/lib/libz.so"
        stub="/system/lib/ld-android.so"
        def obj(name,needed,digit):
            return {"soname":name,"needed":needed,"abi":"arm","sha256":digit*64,"bytes":64}
        objects={init:obj(None,["libz.so"],"a"),linker:obj("ld-android.so",[],"b"),
                 lib:obj("libz.so",["ld-android.so"],"c"),stub:obj("ld-android.so",[],"d")}
        def edge(consumer,name,paths):
            return {"kind":"DT_NEEDED","consumer":consumer,"needed":name,
                    "eligible_candidates":paths,"candidate_sha256":{p:objects[p]["sha256"] for p in paths}}
        graph={"roots":[init,linker],"review":[],"objects":objects,
               "edges":[edge(init,"libz.so",[lib]),edge(lib,"ld-android.so",[linker,stub])]}
        paths=[lib]
        controls={"status":"ORIGINAL_INIT_LINKER_OMISSION_CONTROLS_ONLY",
                  "unused_ld_android_file_omission_verified":True,
                  "missing_transitive_library_rejection_verified":True,
                  "restored_linker_list_verified":True,"staged_hashes_unchanged":True,
                  "interpreter_symbol_binding_verified":False,"android_init_started":False,
                  "property_service_ready_verified":False,"safe_to_flash":False,
                  "restored":{"resolved_paths":paths},"without_ld_android_file":{"resolved_paths":paths}}
        probe={"status":"ORIGINAL_INIT_BOOTSTRAP_LINKER_LIST_ONLY","omission_controls":controls,
               "case":{"status":"MARKER_PASS","exit_code":0,"timeout":False,"output_capped":False,
                       "resolved_paths":paths},"arguments":[linker,"--list",init],
               "transitive_list_audit":m.audit_init_linker_closure(graph,paths),
               "staged_sha256":{p:r["sha256"] for p,r in objects.items()}}
        observation={"status":"ORIGINAL_INIT_ELF_STATIC_ONLY","selected":objects[init],
                     "recursive_dependencies":{"graph":graph},"bootstrap_linker_probe":probe}
        rows=manifest(observation)
        self.assertEqual(set(rows),{init,linker,lib})
        self.assertEqual(rows[init]["mode"],0o555)
        self.assertEqual(rows[lib]["mode"],0o444)
        for field in ("missing_transitive_library_rejection_verified","staged_hashes_unchanged"):
            controls[field]=False
            with self.assertRaises(ValueError):
                manifest(observation)
            controls[field]=True
        probe["staged_sha256"][lib]="0"*64
        with self.assertRaises(ValueError):
            manifest(observation)

    def test_original_init_transport_rejects_missing_or_mixed_guest_evidence(self):
        from r800_wear51_init_payload import SIZE, transport_manifest, inspect_transport
        from r800_qemu_user_init import EXPECTED
        init,linker=m.INIT_PATH,m.INIT_LINKER
        rows={path:{"bytes":64,"mode":mode,"sha256":"a"*64} for path,mode in
              ((init,0o555),(linker,0o555),("/system/lib/libz.so",0o444))}
        report={"status":"PRIVATE_ORIGINAL_INIT_BOOTSTRAP_EXT4_READBACK_ONLY",
                "image_bytes":SIZE,"member_count":3,"members":rows,
                "original_init_sha256":"a"*64,"original_interpreter_sha256":"a"*64,
                "payload_readback_verified":True,"original_xattr_readback_verified":True,
                "ownership_readback_verified":True,"original_system_unchanged":True,
                "guest_mounted":False,"android_init_started":False,
                "property_service_ready_verified":False,"safe_to_flash":False}
        self.assertIn(b"/system/bin/init 64 0555\n",transport_manifest(report))
        disks=[{"name":"init_payload"}]
        prefix=(EXPECTED.rstrip(b"\n")+b"\n"
                b"r800-virt-disk: init_payload serial=PASS block-ro=1 ext4-ro=1\n"
                b"r800-virt-disk: PASS count=1 policy=not-loaded android=not-started\n")
        members=b"".join(f"r800-init-disk: member={path} bytes=64 mode={row['mode']:04o} arm32=1 read=1\n".encode()
                         for path,row in sorted(rows.items()))
        end=b"r800-init-disk: PASS count=3 bytes=192 noexec=1 policy=not-loaded init=not-started\n"
        good=prefix+members+end
        result=inspect_transport(good,report,disks)
        self.assertEqual(result["guest_arm32_member_count"],3)
        self.assertTrue(result["mount_noexec_verified"])
        self.assertFalse(result["android_init_started"])
        for bad in (prefix+end,good.replace(b"bytes=192",b"bytes=191"),
                    good.replace(b"noexec=1",b"noexec=0"),good+end,
                    prefix+b"r800-readonly-init: heartbeat 00000001\n"+members+end,
                    prefix+members.replace(b"arm32=1",b"arm32=0",1)+end,
                    prefix+members.replace(b"mode=0555",b"mode=0444",1)+end):
            with self.assertRaises(ValueError):
                inspect_transport(bad,report,disks)

    def test_original_init_policy_manifest_requires_complete_labels(self):
        from r800_wear51_init_payload import SIZE,policy_manifest
        from pathlib import PurePosixPath
        init,linker=m.INIT_PATH,m.INIT_LINKER
        rows={path:{"bytes":64,"mode":mode,"sha256":"a"*64} for path,mode in
              ((init,0o555),(linker,0o555),("/system/lib/libz.so",0o444))}
        paths=set(rows)
        for path in rows:
            paths.update(str(p) for p in PurePosixPath(path).parents)
        labels={p:{"context":"u:object_r:system_file:s0","xattr_sha256":"b"*64} for p in paths}
        labels[init]["context"]="u:object_r:init_exec:s0"
        report={"status":"PRIVATE_ORIGINAL_INIT_BOOTSTRAP_EXT4_READBACK_ONLY",
                "image_bytes":SIZE,"member_count":3,"members":rows,"source_inode_labels":labels,
                "original_init_sha256":"a"*64,"original_interpreter_sha256":"a"*64,
                "payload_readback_verified":True,"original_xattr_readback_verified":True,
                "ownership_readback_verified":True,"original_system_unchanged":True,
                "guest_mounted":False,"android_init_started":False,
                "property_service_ready_verified":False,"safe_to_flash":False}
        raw=policy_manifest(report)
        self.assertIn(b"/system/bin/init u:object_r:init_exec:s0 64 0555\n",raw)
        self.assertIn(b"/system u:object_r:system_file:s0 0 0755\n",raw)
        self.assertFalse(raw.startswith(b"/ "))
        saved=labels.pop("/system/bin")
        with self.assertRaises(ValueError):
            policy_manifest(report)
        labels["/system/bin"]=saved
        labels[init]["context"]="u:object_r:system_file:s0"
        with self.assertRaises(ValueError):
            policy_manifest(report)

    def test_guest_init_linker_list_requires_exact_providers_and_exit(self):
        from unittest.mock import patch
        from r800_wear51_init_payload import inspect_guest_linker_list
        report={"members":{m.INIT_PATH:{},m.INIT_LINKER:{},
                           "/system/lib/libz.so":{},"/system/lib/bootstrap/libc.so":{}}}
        before=b"r800-init-policy: PASS labels=5 files=4 bytes=256 domain=init enforcing=1\n"
        fork=b"r800-init-linker: fork=PASS mode=list-only\n"
        output=(b"r800-init-linker: output=libz.so => /system/lib/libz.so (0x1234)\n"
                b"r800-init-linker: output=libc.so => /system/lib/bootstrap/libc.so (0x4567)\n")
        end=b"r800-init-linker: exit=0 signal=0 bytes=123\n"
        good=before+fork+output+end
        with patch("r800_wear51_init_payload.inspect_policy_transport",return_value={"enforcing_verified":True}):
            result=inspect_guest_linker_list(good,report)
            self.assertEqual(result["guest_provider_count"],2)
            self.assertFalse(result["android_init_started"])
            for bad in (before+fork+end,good.replace(b"exit=0",b"exit=1"),
                        good.replace(b"signal=0",b"signal=11"),good.replace(b"/system/lib/libz.so",b"/system/lib/libother.so"),
                        before+fork+output+output+end,good+end,
                        before+fork+b"r800-readonly-init: heartbeat 00000001\n"+output+end):
                with self.assertRaises(ValueError):
                    inspect_guest_linker_list(bad,report)

    def test_guest_init_linker_denial_requires_exact_avc_and_exit(self):
        from unittest.mock import patch
        from r800_wear51_init_payload import inspect_guest_linker_denial
        before=b"r800-init-policy: PASS labels=38 files=33 bytes=9505516 domain=init enforcing=1\n"
        fork=b"r800-init-linker: fork=PASS mode=list-only\n"
        avc=(b'audit: type=1400 audit(0.432:6): avc:  denied " {" execute_no_trans" } for " '
             b'pid=28 comm="galwear-diagnos" path="/system/bin/bootstrap/linker" dev="vda" ino=15 '
             b'scontext=u:r:init:s0 tcontext=u:object_r:system_linker_exec:s0 tclass=file permissive=0\n')
        output=b"r800-init-linker: output=execve errno=13\n"
        end=b"r800-init-linker: exit=126 signal=0 bytes=16\n"
        good=before+fork+avc+output+end
        with patch("r800_wear51_init_payload.inspect_policy_transport",return_value={"enforcing_verified":True}):
            result=inspect_guest_linker_denial(good,{})
            self.assertTrue(result["direct_exec_denial_verified"])
            self.assertFalse(result["original_linker_list_verified"])
            for bad in (before+fork+output+end,good.replace(b"permissive=0",b"permissive=1"),
                        good.replace(b"execute_no_trans",b"execute"),good.replace(b"pid=28",b"pid=1"),
                        good.replace(b"errno=13",b"errno=2"),good.replace(b"exit=126",b"exit=0"),
                        good.replace(b"dev=\"vda\"",b"dev=\"vdb\""),before+avc+fork+output+end,
                        before+fork+avc+avc+output+end,good+end):
                with self.assertRaises(ValueError):
                    inspect_guest_linker_denial(bad,{})

    def test_guest_interp_requires_ordered_pid1_mapping_evidence(self):
        from unittest.mock import patch
        from r800_wear51_init_payload import inspect_guest_interp,INTERP_MARKER
        from r800_wear51_policy_boot import TRANSITION_MARKERS
        mount=b"r800-init-policy: mount=PASS block-ro=1 ext4-ro=1 nosuid=1 nodev=1 noexec=0 same-inode=1 backing-noexec=1\n"
        early=b"r800-init-interp: devices=PASS null=1 urandom=1\n"
        late=b"r800-init-interp: devices=verified null=1 urandom=1\n"
        access=b"r800-init-policy: PASS labels=38 files=33 bytes=9505516 domain=init enforcing=1\n"
        transition=b"\n".join(TRANSITION_MARKERS)+b"\n"
        marker=INTERP_MARKER+b"\n"
        sig=b"r800-init-interp: sigchld=PASS signalfd=1 epoll=1 reap=1 arm32=1 enforcing=1\n"
        good=mount+early+transition+late+access+sig+marker
        with patch("r800_wear51_init_payload.inspect_policy_transport",return_value={"enforcing_verified":True}):
            result=inspect_guest_interp(good,{})
            self.assertTrue(result["original_interpreter_mapping_verified"])
            self.assertTrue(result["diagnostic_pid1_verified"])
            self.assertTrue(result["arm32_signalfd_epoll_sigchld_verified"])
            self.assertFalse(result["android_init_started"])
            for bad in (good.replace(marker,b""),good.replace(sig,b""),good.replace(b"signalfd=1",b"signalfd=0"),
                        good.replace(b"at-base=1",b"at-base=0"),
                        good.replace(b"libc-map=1",b"libc-map=0"),good.replace(b"pid=1",b"pid=2"),
                        mount+transition+early+late+access+sig+marker,
                        mount+early+transition+late+sig+access+marker,
                        mount+early+transition+late+access+sig+b"r800-readonly-init: heartbeat 00000001\n"+marker,
                        good+marker,good+b"r800-init-linker: fork=PASS mode=list-only\n"):
                with self.assertRaises(ValueError):
                    inspect_guest_interp(bad,{})

    def test_stock_init_entry_requires_original_ordered_log(self):
        from r800_wear51_init_payload import (inspect_stock_init_entry,STOCK_MOUNT,
                                                STOCK_PREPARED,STOCK_ENTRY,STOCK_TOKEN)
        from r800_qemu_user_init import EXPECTED
        good=b"\n".join([b"Machine model: linux,dummy-virt",
            b"Kernel command line: console=ttyAMA0 printk.devkmsg=on "+STOCK_TOKEN.encode(),
            b"CPU features: detected: 32-bit EL0 Support",EXPECTED.rstrip(b"\n"),
            STOCK_MOUNT,STOCK_PREPARED,b"r800-wear51-transition: tmpfs-dev=ready",
            b"audit: type=1403 audit(0.1:2): lsm=selinux res=1",STOCK_ENTRY])+b"\n"
        result=inspect_stock_init_entry(good)
        self.assertTrue(result["original_init_main_executed"])
        self.assertFalse(result["full_android_boot_verified"])
        self.assertTrue(inspect_stock_init_entry(good+b"Kernel panic - not syncing\n")["post_entry_failure_observed"])
        for bad in (good.replace(STOCK_ENTRY,b""),good.replace(STOCK_ENTRY,b"r800-fake: "+STOCK_ENTRY),
                    good.replace(b"res=1",b"res=0"),good.replace(STOCK_TOKEN.encode(),b"other=1"),
                    good.replace(STOCK_PREPARED,b""),good+STOCK_ENTRY+b"\n",
                    good.replace(STOCK_ENTRY,b"Kernel panic\n"+STOCK_ENTRY),
                    good+b"r800-readonly-init: heartbeat 00000001\n"):
            with self.assertRaises(ValueError):
                inspect_stock_init_entry(bad)

    def test_stock_property_checkpoint_requires_original_progress_without_failure(self):
        from unittest.mock import patch
        from r800_wear51_init_payload import (inspect_stock_property_progress,STOCK_ENTRY,
                                                STOCK_PROPERTY_TOKEN)
        from r800_qemu_user_init import EXPECTED
        cmd=b"Kernel command line: "+STOCK_PROPERTY_TOKEN.encode()+b"\n"
        entry=STOCK_ENTRY+b"\n"
        progress=b"init: Couldn't load property file '/system/build.prop': No such file or directory\n"
        good=cmd+entry+progress
        with patch("r800_wear51_init_payload.inspect_stock_init_entry",return_value={
                "android_init_started":True,"post_entry_failure_observed":False}):
            result=inspect_stock_property_progress(good)
            self.assertTrue(result["original_property_area_init_returned"])
            self.assertFalse(result["property_service_ready_verified"])
            for bad in (cmd+entry,good+progress,entry+progress,
                        cmd+entry+b"init: Failed to initialize property area\n"+progress,
                        cmd+entry+b"init: Could not read properties from '/plat_property_contexts': No such file\n"+progress,
                        cmd+progress+entry,good.replace(b"/system/build.prop",b"/vendor/build.prop")):
                with self.assertRaises(ValueError):
                    inspect_stock_property_progress(bad)

    def test_stock_property_optional_odm_requires_donor_absence_and_checkpoint_order(self):
        from unittest.mock import patch
        from r800_wear51_init_payload import (inspect_stock_property_progress,stock_odm_absent,
                                                STOCK_ENTRY,STOCK_PROPERTY_TOKEN,ODM_MISSING)
        pins={"source_sha":"fixture","factory_sha256":"factory"}
        inventory={**pins,"partitions":{k+"_a":{} for k in ("system","system_ext","vendor","product")}}
        intake={**pins,"status":"ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY",
                "property_contexts":{k:{} for k in ("system","system_ext","vendor","product")}}
        self.assertTrue(stock_odm_absent(intake,inventory))
        with self.assertRaises(ValueError):
            stock_odm_absent(intake,{**inventory,"partitions":{**inventory["partitions"],"odm_a":{}}})
        with self.assertRaises(ValueError):
            stock_odm_absent(intake,{**inventory,"partitions":{"system_a":{}}})
        cmd=b"Kernel command line: "+STOCK_PROPERTY_TOKEN.encode()+b"\n"
        entry=STOCK_ENTRY+b"\n"
        progress=b"init: Couldn't load property file '/system/build.prop': open() failed: No such file or directory\n"
        apex=b'init: mount("tmpfs", "/apex", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV, "mode=0755,uid=0,gid=0") failed.: No such file or directory\n'
        fatal=b"init: InitFatalReboot: signal 6\n"
        good=cmd+entry+ODM_MISSING+b"\n"+progress+apex+fatal
        with patch("r800_wear51_init_payload.inspect_stock_init_entry",return_value={
                "android_init_started":True,"post_entry_failure_observed":True}):
            result=inspect_stock_property_progress(good,odm_absent=True)
            self.assertTrue(result["original_property_boot_defaults_checkpoint_verified"])
            self.assertTrue(result["optional_odm_context_missing_observed"])
            self.assertTrue(result["post_property_checkpoint_failure_observed"])
            self.assertTrue(result["apex_mountpoint_missing_observed"])
            self.assertFalse(result["property_service_ready_verified"])
            with self.assertRaises(ValueError):
                inspect_stock_property_progress(good)
            for bad in (good.replace(ODM_MISSING,ODM_MISSING.replace(b"odm_",b"vendor_")),
                        good.replace(ODM_MISSING,ODM_MISSING.replace(b"No such file or directory",b"Permission denied")),
                        good.replace(progress,fatal+progress),
                        good.replace(ODM_MISSING,ODM_MISSING+b"\n"+ODM_MISSING),
                        cmd+entry+progress+ODM_MISSING+b"\n",
                        cmd+entry+b"init: Failed to initialize property area\n"+progress):
                with self.assertRaises(ValueError):
                    inspect_stock_property_progress(bad,odm_absent=True)

    def test_property_symbol_contract_does_not_claim_runtime(self):
        init={"abi":"arm","symbol_imports":[{"name":"__system_property_area_init"},{"name":"unrelated"}]}
        libc={"abi":"arm","soname":"libc.so","symbol_exports":[{"name":n} for n in m.PROPERTY_AREA_APIS]}
        report=m.property_symbol_contract(init,libc)
        self.assertTrue(report["all_required_exports_observed"])
        self.assertEqual(report["init_property_imports"],["__system_property_area_init"])
        self.assertFalse(report["property_area_initialized"])
        self.assertFalse(report["symbol_binding_verified"])
        libc["symbol_exports"].pop()
        self.assertEqual(m.property_symbol_contract(init,libc)["missing_exports"],["__system_property_wait"])
        with self.assertRaises(ValueError):
            m.property_symbol_contract(init,{**libc,"abi":"aarch64"})

    def test_probe_property_policy_concrete_context(self):
        lookup={"name":"debug.galwear.property_probe","context":"u:object_r:debug_prop:s0","type":"string"}
        rules=m.probe_policy_rules(lookup)
        self.assertIn(("shell","debug_prop","file","map"),rules)
        self.assertIn(("init","debug_prop","file","create"),rules)
        self.assertNotIn(("shell","property_type","file","map"),rules)
        for key,value in (("name","ro.foo"),("type","bool"),("context","invalid")):
            with self.assertRaises(ValueError):
                m.probe_policy_rules({**lookup,key:value})

    def test_probe_serializer_marker(self):
        from r800_wear51_property_info import parse_marker
        marker="1424 1082 105468 393 26\ndebug.galwear.property_probe u:object_r:debug_prop:s0 string"
        metrics,lookup=parse_marker(marker)
        self.assertEqual(metrics,(1424,1082,105468,393,26))
        self.assertEqual(lookup["context"],"u:object_r:debug_prop:s0")
        for bad in (marker.replace("1424","0"),marker.replace("debug_prop","bad/label"),marker+"\nextra"):
            with self.assertRaises(ValueError):
                parse_marker(bad)

    def test_split_inventory_and_provenance(self):
        parts={}
        for part,name in m.CONTEXT_NAMES.items():
            if part=="odm":
                continue
            path="/etc/selinux/"+name
            row={"status":"ORIGINAL_METADATA_ONLY","entry":{"type":"regular","inode":7},
                 "sha256":"a"*64,"bytes":42,"property_text":{"entries":1}}
            parts[part+"_a"]={"status":"ORIGINAL_PARTITION_POLICY_METADATA_ONLY",
                              "roots":{"/etc/selinux":{"members":{path:row}}}}
        policy={"source_sha":"s","factory_sha256":"f","partitions":parts,
                "precompiled_binding":{"partition_ids_matched":True}}
        init={"status":"ORIGINAL_INIT_ELF_STATIC_ONLY"}
        good=m.summarize(policy,init,"s","f")
        self.assertEqual(good["status"],"ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY")
        for key in ("android_init_started","property_area_initialized","property_service_ready_verified","safe_to_flash"):
            self.assertFalse(good[key])
        self.assertEqual(m.summarize(policy,init,"other","f")["status"],"REVIEW_REQUIRED")
        self.assertEqual(m.summarize(policy,{},"s","f")["status"],"REVIEW_REQUIRED")
        prod=parts["product_a"]["roots"]["/etc/selinux"]["members"]["/etc/selinux/product_property_contexts"]
        prod["property_text"]=m.property_text(b"# original comment only\n")
        good=m.summarize(policy,init,"s","f")
        self.assertEqual(good["status"],"ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY")
        self.assertEqual(good["comment_only_partitions"],["product"])
        self.assertEqual(good["active_property_context_entries"],3)
        platform=parts["system_a"]["roots"]["/etc/selinux"]["members"]["/etc/selinux/plat_property_contexts"]
        platform["property_text"]=m.property_text(b"# no platform rules\n")
        self.assertEqual(m.summarize(policy,init,"s","f")["status"],"REVIEW_REQUIRED")
        platform["property_text"]={"entries":1}
        parts.pop("vendor_a")
        self.assertEqual(m.summarize(policy,init,"s","f")["status"],"REVIEW_REQUIRED")

if __name__=="__main__":
    unittest.main()
