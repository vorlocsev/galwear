from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_service_manager as m

class ServiceManagerIntake(unittest.TestCase):
    def test_exact_rc_entrypoint(self):
        raw=b"service servicemanager /system/bin/servicemanager\n    class core\n    user system\n"
        with patch.object(m,"ext4_member",return_value=raw):
            row=m.config_evidence(("tool","img","scratch"),m.CONFIGS[0])
            self.assertTrue(row["expected_entrypoint"])
            self.assertEqual(row["options"],["class core","user system"])
        with patch.object(m,"ext4_member",return_value=raw.replace(b"/system/bin/servicemanager",b"/system/bin/other")):
            self.assertFalse(m.config_evidence(("tool","img","scratch"),m.CONFIGS[0])["expected_entrypoint"])
        with self.assertRaises(ValueError):
            m.config_evidence(("tool","img","scratch"),"/data/unknown")
    def test_separate_static_graph_and_no_runtime_claim(self):
        sources={k:("tool",k,"scratch") for k in ("system","runtime","art")}
        info={"abi":"arm","elf_type":"ET_DYN","sha256":"a"*64}
        graph={"objects":{m.ROOT:{"bytes":42,"sha256":"a"*64}},"edges":[],"counts":{},"review":{}}
        with patch.object(m,"locate",return_value=(5,42)),patch.object(m,"ext4_member",return_value=b"x"*42),patch.object(m,"classify",return_value=info),patch.object(m,"mapping_inventory",return_value={"status":"DIRECTORY_OBSERVED"}),patch.object(m,"dependency_audit",return_value=graph) as dep,patch.object(m,"config_evidence",return_value={"status":"ORIGINAL_METADATA_ONLY","expected_entrypoint":True}):
            r=m.audit(sources)
            self.assertEqual(r["status"],"ORIGINAL_SERVICE_MANAGER_STATIC_CANDIDATES_ONLY")
            dep.assert_called_once_with(sources,roots=(m.ROOT,))
            for key in ("service_manager_started","context_manager_registered","namespace_resolution_verified","selinux_policy_loaded","service_lookup_verified","safe_to_flash"):
                self.assertFalse(r[key])
            dep.reset_mock()
            incomplete=m.audit({"system":sources["system"]})
            self.assertEqual(incomplete["missing_required_sources"],["art","runtime"])
            self.assertEqual(incomplete["original_elf"],info)
            dep.assert_not_called()
            graph["edges"].append({"eligible_candidates":[]})
            self.assertEqual(m.audit(sources)["status"],"REVIEW_REQUIRED")

    def test_mapping_inventory_does_not_infer_policy_version(self):
        with patch.object(m,"list_directory",return_value={"status":"DIRECTORY_OBSERVED","entries":{
                "202404.cil":{"type":"regular"},"35.0.cil":{"type":"symlink"},
                "notes":{"type":"regular"}}}):
            r=m.mapping_inventory(("tool","img","scratch"))
        self.assertEqual(r["regular_cil_names"],["202404.cil"])
        self.assertFalse(r["mapping_selected"])
        self.assertFalse(r["vendor_policy_version_verified"])

    def test_linker_list_checks_real_paths_without_service_start(self):
        from r800_wear51_art_probe import guest_path, zygote_config, SERVICE_MANAGER
        self.assertEqual(guest_path(SERVICE_MANAGER),m.PATH)
        paths={"/system/lib/libbinder.so","/system/lib/libselinux.so",
               "/apex/com.android.runtime/lib/bionic/libc.so"}
        stdout="\n".join(p.rsplit("/",1)[-1]+" => "+p+" (0x1234)" for p in sorted(paths))
        staged={p:"a"*64 for p in paths}
        self.assertEqual(m.evaluate_linker(0,stdout,"",[],False,False,staged)[0],"MARKER_PASS")
        for rc,out,err,timeout,capped in ((1,stdout,"",False,False),
                (0,stdout,"cannot locate symbol",False,False),
                (0,stdout+"\nlibbad.so => not found","",False,False),
                (0,stdout,"",True,False),(0,stdout,"",False,True)):
            self.assertEqual(m.evaluate_linker(rc,out,err,[],timeout,capped,staged)[0],"REVIEW_REQUIRED")
        self.assertEqual(m.evaluate_linker(0,stdout,"",[],False,False,{})[0],"REVIEW_REQUIRED")
        objs={SERVICE_MANAGER:{"soname":None,"needed":["libbinder.so","libc.so"]},
              "system:/system/lib/libbinder.so":{"soname":"libbinder.so","needed":["libc.so"]},
              "runtime:/bin/linker":{"soname":"ld-android.so"}}
        objs.update({"runtime:/lib/bionic/"+n:{"soname":n} for n in ("libc.so","libm.so","libdl.so")})
        with self.assertRaises(ValueError):
            zygote_config(objs)
        config=zygote_config(objs,service_manager=True)
        self.assertIn("namespace.default.link.runtime.shared_libs = libc.so",config)
        self.assertNotIn("allow_all_shared_libs",config)
        with self.assertRaises(ValueError):
            zygote_config(objs,service_manager=True,app_tool=True)

    def test_bootstrap_linker_keeps_original_identity(self):
        from unittest.mock import patch
        with patch("r800_wear51_sm_system.elf_interpreter",return_value="/system/bin/bootstrap/linker"), patch.object(m,"list_directory",side_effect=[
                {"status":"DIRECTORY_OBSERVED","entries":{"linker":{"type":"regular"}}},
                {"status":"DIRECTORY_OBSERVED","entries":{"libc.so":{"type":"regular"}}}]), patch.object(m,"ext4_member",return_value=b"original"),patch.object(m,"classify",side_effect=lambda path,raw:{"abi":"arm","elf_type":"ET_DYN","sha256":"a"*64,"soname":path.rsplit("/",1)[-1] if path.endswith(".so") else "ld-android.so"}):
            row=m.bootstrap_inventory(("tool","img","scratch"),b"service")
        self.assertEqual(row["status"],"ORIGINAL_BOOTSTRAP_LINKER_STATIC_ONLY")
        self.assertFalse(row["bootstrap_linker_executed"])
        self.assertEqual(row["bootstrap_lib_directory"]["entries"],["libc.so"])
        self.assertFalse(row["complete_original_bootstrap_set"])
        self.assertEqual(row["library_members"]["/system/lib/bootstrap/libc.so"]["status"],"ORIGINAL_BOOTSTRAP_LIBRARY_STATIC_ONLY")
        self.assertEqual(row["library_members"]["/system/lib/bootstrap/libm.so"]["status"],"REVIEW_REQUIRED")

    def test_complete_bootstrap_requires_all_four_correct_sonames(self):
        names=[path.rsplit("/",1)[-1] for path in m.BOOTSTRAP_LIBS]
        def listing(tool,image,path):
            return {"status":"DIRECTORY_OBSERVED","entries":{
                name:{"type":"regular"} for name in (["linker"] if path.endswith("/bin/bootstrap") else names)}}
        def classify(path,raw):
            return {"abi":"arm","elf_type":"ET_DYN","bytes":len(raw),
                    "sha256":"a"*64,"soname":path.rsplit("/",1)[-1] if path.endswith(".so") else "ld-android.so"}
        with patch("r800_wear51_sm_system.elf_interpreter",return_value=m.BOOTSTRAP_LINKER), patch.object(m,"list_directory",side_effect=listing),patch.object(m,"ext4_member",return_value=b"original"),patch.object(m,"classify",side_effect=classify):
            row=m.bootstrap_inventory(("tool","img","scratch"),b"service")
            self.assertTrue(row["complete_original_bootstrap_set"])
            self.assertEqual(set(row["library_members"]),set(m.BOOTSTRAP_LIBS))
        def wrong(path,raw):
            info=classify(path,raw)
            if path.endswith("/libm.so"):
                info["soname"]="wrong.so"
            return info
        with patch("r800_wear51_sm_system.elf_interpreter",return_value=m.BOOTSTRAP_LINKER), patch.object(m,"list_directory",side_effect=listing),patch.object(m,"ext4_member",return_value=b"original"),patch.object(m,"classify",side_effect=wrong):
            row=m.bootstrap_inventory(("tool","img","scratch"),b"service")
            self.assertFalse(row["complete_original_bootstrap_set"])
        with patch("r800_wear51_sm_system.elf_interpreter",return_value=m.BOOTSTRAP_LINKER),patch.object(m,"list_directory",side_effect=ValueError("test read error")):
            row=m.bootstrap_inventory(("tool","img","scratch"),b"service")
            self.assertFalse(row["complete_original_bootstrap_set"])
            self.assertEqual(row["status"],"REVIEW_REQUIRED")

if __name__=="__main__":
    unittest.main()
