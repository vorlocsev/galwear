"""Synthetic ART candidate graph tests; no proprietary binaries."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_art_dependencies as graph

def elf(soname,needed=(),abi="arm"):
    return {"abi":abi,"elf_type":"ET_DYN","has_dynamic":True,
            "custom_search_path":False,"soname":soname,"needed":list(needed)}

class ArtDependenciesTests(unittest.TestCase):
    def run_graph(self,infos,candidates):
        with patch.object(graph,"inspect",side_effect=lambda raw:infos[raw.decode()]):
            return graph.walk(lambda path:path.encode(),lambda name:candidates.get(name,()),("root",))

    def test_transitive_and_cycle(self):
        infos={"root":elf(None,["a.so"]),"a":elf("a.so",["b.so"]),"b":elf("b.so",["a.so"])}
        r=self.run_graph(infos,{"a.so":["a"],"b.so":["b"]})
        self.assertEqual(len(r["objects"]),3)
        self.assertEqual(r["counts"],{"SINGLE_STATIC_CANDIDATE":3})
        self.assertFalse(r["namespace_resolution_verified"])

    def test_ambiguity_preserved(self):
        r=self.run_graph({"root":elf(None,["a.so"]),"a":elf("a.so"),"b":elf("a.so")},
                         {"a.so":["a","b"]})
        self.assertEqual(r["edges"][0]["status"],"MULTIPLE_CANDIDATES")
        self.assertEqual(r["edges"][0]["eligible_candidates"],["a","b"])

    def test_identical_candidates_not_namespace_proof(self):
        infos={"root":elf(None,["a.so"]),"shared":elf("a.so")}
        with patch.object(graph,"inspect",side_effect=lambda raw:infos[raw.decode()]):
            r=graph.walk(lambda p: b"root" if p=="root" else b"shared",
                         lambda name:["art/a","statsd/a"],("root",))
        self.assertEqual(r["edges"][0]["status"],"MULTIPLE_CANDIDATES")
        self.assertTrue(r["edges"][0]["candidate_bytes_identical"])
        self.assertTrue(r["ambiguous_names"]["a.so"]["candidate_bytes_identical"])
        self.assertFalse(r["namespace_resolution_verified"])

    def test_different_candidates_remain_ambiguous(self):
        r=self.run_graph({"root":elf(None,["a.so"]),"a":elf("a.so"),"b":elf("a.so")},
                         {"a.so":["a","b"]})
        self.assertFalse(r["ambiguous_names"]["a.so"]["candidate_bytes_identical"])
        self.assertEqual(len(set(r["ambiguous_names"]["a.so"]["candidate_sha256"].values())),2)

    def test_missing_and_wrong_abi(self):
        r=self.run_graph({"root":elf(None,["a.so","b.so"]),"b":elf("b.so",abi="arm64")},
                         {"b.so":["b"]})
        self.assertEqual(r["counts"],{"NOT_FOUND_IN_SELECTED_DIRS":1,"NO_ELIGIBLE_CANDIDATE":1})
        self.assertIn("b",r["review"])

    def test_wrong_soname(self):
        r=self.run_graph({"root":elf(None,["a.so"]),"b":elf("b.so")},{"a.so":["b"]})
        self.assertEqual(r["edges"][0]["status"],"NO_ELIGIBLE_CANDIDATE")

    def test_observed_dlopen_recurses_without_faking_needed(self):
        infos={"root":elf(None),"palette":elf("libartpalette-system.so",["dep.so"]),
               "dep":elf("dep.so")}
        with patch.object(graph,"inspect",side_effect=lambda raw:infos[raw.decode()]):
            r=graph.walk(lambda p:p.encode(),
                         lambda n:{"libartpalette-system.so":["palette"],"dep.so":["dep"]}[n],
                         ("root",),runtime_loads={"root":("libartpalette-system.so",)})
        self.assertEqual(r["objects"]["root"]["needed"],[])
        self.assertEqual([e["kind"] for e in r["edges"]],["OBSERVED_DLOPEN","DT_NEEDED"])
        self.assertEqual(r["counts"],{"SINGLE_STATIC_CANDIDATE":2})

    def test_missing_observed_dlopen_is_not_success(self):
        with patch.object(graph,"inspect",return_value=elf(None)):
            r=graph.walk(lambda p:b"fixture",lambda n:[],("root",),
                         runtime_loads={"root":("libartpalette-system.so",)})
        self.assertEqual(r["edges"][0]["kind"],"OBSERVED_DLOPEN")
        self.assertEqual(r["edges"][0]["status"],"NOT_FOUND_IN_SELECTED_DIRS")

    def test_vm_requires_original_regular_executable(self):
        sources={"art":("debugfs","image","scratch")}
        with patch.object(graph,"list_directory",return_value={"entries":{"dalvikvm32":{"type":"symlink"}}}), patch.object(graph,"audit") as audit:
            result=graph.audit_vm(sources)
            self.assertEqual(result["status"],"REVIEW_REQUIRED")
            audit.assert_not_called()
        root="art:/bin/dalvikvm32"
        with patch.object(graph,"list_directory",return_value={"entries":{"dalvikvm32":{"type":"regular"}}}), patch.object(graph,"audit",return_value={"objects":{root:{}}, "review":{}, "edges":[]}) as audit:
            result=graph.audit_vm(sources)
            self.assertEqual(result["status"],"DALVIKVM32_STATIC_CANDIDATES_ONLY")
            self.assertFalse(result["java_code_executed"])
            audit.assert_called_once_with(sources,roots=(root,))

    def test_i18n_candidate_is_read_only_from_selected_directory(self):
        sources={n:("debugfs",n,"scratch") for n in ("system","runtime","art","statsd","i18n")}
        def listing(tool,image,path):
            return {"status":"OBSERVED","entries":{"libicu.so":{"type":"regular"}} if image=="i18n" and path=="/lib" else {}}
        def load(tool,image,path,limit,scratch):
            return b"icu" if image=="i18n" and path=="/lib/libicu.so" else b"root"
        with patch.object(graph,"list_directory",side_effect=listing), patch.object(graph,"ext4_member",side_effect=load), patch.object(graph,"inspect",side_effect=lambda raw:elf("libicu.so") if raw==b"icu" else elf(None,["libicu.so"])):
            r=graph.audit(sources,roots=("art:/bin/dalvikvm32",))
            self.assertEqual(r["edges"][0]["eligible_candidates"],["i18n:/lib/libicu.so"])
            self.assertFalse(r["namespace_resolution_verified"])
            del sources["i18n"]
            r=graph.audit(sources,roots=("art:/bin/dalvikvm32",))
            self.assertEqual(r["edges"][0]["status"],"NOT_FOUND_IN_SELECTED_DIRS")

    def test_public_preloads_include_transitive_dependencies_and_missing(self):
        infos={"root":elf(None),"android":elf("libandroid.so",["libdep.so"]),"dep":elf("libdep.so")}
        with patch.object(graph,"inspect",side_effect=lambda raw:infos[raw.decode()]):
            r=graph.walk(lambda p:p.encode(),lambda n:{"libandroid.so":["android"],"libdep.so":["dep"]}.get(n,()),("root",),public_preloads=("libandroid.so","libmissing.so"))
        self.assertEqual(r["public_preloads"],["libandroid.so","libmissing.so"])
        self.assertEqual([e["kind"] for e in r["edges"]],["PUBLIC_PRELOAD","PUBLIC_PRELOAD","DT_NEEDED"])
        self.assertEqual(r["edges"][1]["status"],"NOT_FOUND_IN_SELECTED_DIRS")
        self.assertEqual(r["edges"][2]["eligible_candidates"],["dep"])
        self.assertFalse(r["namespace_resolution_verified"])
        with self.assertRaises(ValueError):
            graph.walk(lambda p:b"",lambda n:(),("root",),public_preloads=("../libbad.so",))

    def test_nnapi_public_preload_candidate(self):
        sources={n:("debugfs",n,"scratch") for n in ("system","runtime","art","statsd","neuralnetworks")}
        name="libneuralnetworks.so"
        def listing(tool,image,path):
            return {"status":"OBSERVED","entries":{name:{"type":"regular"}} if image=="neuralnetworks" and path=="/lib" else {}}
        def load(tool,image,path,limit,scratch):
            return b"nnapi" if image=="neuralnetworks" and path=="/lib/"+name else b"root"
        with patch.object(graph,"list_directory",side_effect=listing), patch.object(graph,"ext4_member",side_effect=load), patch.object(graph,"inspect",side_effect=lambda raw:elf(name) if raw==b"nnapi" else elf(None)):
            r=graph.audit(sources,roots=("art:/bin/dalvikvm32",),public_preloads=(name,))
            self.assertEqual(r["edges"][0]["eligible_candidates"],["neuralnetworks:/lib/"+name])
            self.assertFalse(r["namespace_resolution_verified"])
            del sources["neuralnetworks"]
            r=graph.audit(sources,roots=("art:/bin/dalvikvm32",),public_preloads=(name,))
            self.assertEqual(r["edges"][0]["status"],"NOT_FOUND_IN_SELECTED_DIRS")

    def test_zygote_requires_original_regular_entrypoint(self):
        sources={"system":("debugfs","system","scratch")}
        root=graph.ZYGOTE_ROOT
        for invalid in (None,ValueError("Expected regular donor file")):
            with patch.object(graph,"locate",side_effect=invalid if isinstance(invalid,Exception) else None,return_value=None),patch.object(graph,"audit") as audit:
                self.assertEqual(graph.audit_zygote(sources)["status"],"REVIEW_REQUIRED")
                audit.assert_not_called()
        with patch.object(graph,"locate",return_value=(42,10516)) as locate,patch.object(graph,"list_directory",side_effect=ValueError("Invalid directory metadata")),patch.object(graph,"audit",return_value={"objects":{root:{"bytes":10516}}, "review":{}, "edges":[]}) as audit:
            result=graph.audit_zygote(sources)
            self.assertEqual(result["status"],"APP_PROCESS32_STATIC_CANDIDATES_ONLY")
            self.assertFalse(result["zygote_executed"])
            self.assertEqual(result["entry"],{"type":"regular","inode":42,"bytes":10516})
            locate.assert_called_once_with("debugfs","system","/system/bin/app_process32",graph.MAX_MEMBER)
            audit.assert_called_once_with(sources,roots=(root,),zygote=True)
        with patch.object(graph,"locate",return_value=(42,10516)),patch.object(graph,"audit",return_value={"objects":{root:{"bytes":1}}, "review":{}, "edges":[]}):
            self.assertEqual(graph.audit_zygote(sources)["status"],"REVIEW_REQUIRED")

    def test_app_tool_observed_loads_are_not_static_needed(self):
        sources={p:("debugfs",p,"scratch") for p in ("system","runtime","art")}
        def listing(tool,image,path):
            return {"status":"OBSERVED","entries":{n:{"type":"regular"} for n in ("libnativehelper.so","libart.so")} if image=="art" and path=="/lib" else {}}
        def load(tool,image,path,limit,scratch):
            return path.rsplit("/",1)[-1].encode() if image=="art" else b"root"
        with patch.object(graph,"list_directory",side_effect=listing),patch.object(graph,"ext4_member",side_effect=load),patch.object(graph,"inspect",side_effect=lambda raw:elf(raw.decode()) if raw!=b"root" else elf(None)):
            base=graph.audit(sources,roots=(graph.ZYGOTE_ROOT,),zygote=True)
            self.assertEqual(base["edges"],[])
            result=graph.audit(sources,roots=(graph.ZYGOTE_ROOT,),zygote=True,app_tool=True)
            self.assertEqual(result["objects"][graph.ZYGOTE_ROOT]["needed"],[])
            self.assertEqual([(e["kind"],e["needed"],e["eligible_candidates"]) for e in result["edges"]],
                [("OBSERVED_DLOPEN",n,["art:/lib/"+n]) for n in ("libnativehelper.so","libart.so")])
            with self.assertRaises(ValueError):
                graph.audit(sources,app_tool=True)

    def test_app_tool_public_preloads_are_separate_from_static_zygote(self):
        root=graph.ZYGOTE_ROOT
        with patch.object(graph,"inspect",side_effect=lambda raw:elf(None) if raw==b"root" else elf("libpublic.so")):
            result=graph.walk(lambda p:b"root" if p==root else b"libpublic.so",
                              lambda n:["public"],(root,),zygote=True,app_tool=True,
                              public_preloads=("libpublic.so",))
            self.assertEqual(result["edges"][0]["kind"],"PUBLIC_PRELOAD")
            self.assertEqual(result["edges"][0]["eligible_candidates"],["public"])
            with self.assertRaises(ValueError):
                graph.walk(lambda p:b"",lambda n:(),(root,),zygote=True,public_preloads=("libpublic.so",))
            with self.assertRaises(ValueError):
                graph.walk(lambda p:b"",lambda n:(),(root,),app_tool=True)

    def test_app_tool_boot_jni_roots_are_explicit_and_bounded(self):
        root=graph.ZYGOTE_ROOT
        jni=tuple("art:/lib/"+n for n in graph.APP_BOOT_JNI)+("i18n:/lib/libicu_jni.so",)
        with patch.object(graph,"inspect",side_effect=lambda raw:elf(None) if raw==b"root" else elf(raw.decode())):
            result=graph.walk(lambda p:b"root" if p==root else p.rsplit("/",1)[-1].encode(),
                              lambda n:[],(root,),zygote=True,app_tool=True,boot_jni_roots=jni)
            self.assertEqual(set(result["objects"]),{root,*jni})
            self.assertEqual(result["boot_jni_roots"],list(jni))
            self.assertEqual(result["edges"],[])
            for bad in (jni[:-1],jni[:-1]+("system:/system/lib/libicu_jni.so",)):
                with self.assertRaises(ValueError):
                    graph.walk(lambda p:b"",lambda n:[],(root,),zygote=True,app_tool=True,boot_jni_roots=bad)
            with self.assertRaises(ValueError):
                graph.walk(lambda p:b"",lambda n:[],(root,),zygote=True,boot_jni_roots=jni)

    def test_connectivity_jni_root_is_separate_and_scoped(self):
        root=graph.ZYGOTE_ROOT
        jni=tuple("art:/lib/"+n for n in graph.APP_BOOT_JNI)+("i18n:/lib/libicu_jni.so",)
        with patch.object(graph,"inspect",side_effect=lambda raw:elf(None) if raw==b"root" else elf(raw.decode())):
            load=lambda p:b"root" if p==root else p.rsplit("/",1)[-1].encode()
            r=graph.walk(load,lambda n:[],(root,),zygote=True,app_tool=True,
                         boot_jni_roots=jni,connectivity_jni=True)
            self.assertIn(graph.TETHERING_JNI,r["objects"])
            self.assertEqual(r["connectivity_jni_root"],graph.TETHERING_JNI)
            base=graph.walk(load,lambda n:[],(root,),zygote=True,app_tool=True,boot_jni_roots=jni)
            self.assertNotIn(graph.TETHERING_JNI,base["objects"])
            with self.assertRaises(ValueError):
                graph.walk(load,lambda n:[],(root,),zygote=True,app_tool=True,connectivity_jni=True)

    def test_zygote_budget_is_independent_and_root_scoped(self):
        root=graph.ZYGOTE_ROOT
        with patch.object(graph,"MAX_OBJECTS",1),patch.object(graph,"inspect",side_effect=lambda raw:elf(None,["libdep.so"]) if raw==b"root" else elf("libdep.so")):
            result=graph.walk(lambda p:b"root" if p==root else b"dep",
                              lambda n:["dep"],(root,),zygote=True)
            self.assertEqual(len(result["objects"]),2)
            with self.assertRaises(ValueError):
                graph.walk(lambda p:b"",lambda n:(),("unrelated",),zygote=True)
            with self.assertRaises(ValueError):
                graph.walk(lambda p:b"",lambda n:(),(root,),zygote=True,public_preloads=("libdep.so",))

    def test_budget(self):
        with patch.object(graph,"MAX_OBJECTS",1):
            with self.assertRaisesRegex(ValueError,"budget"):
                self.run_graph({"root":elf(None,["a.so"]),"a":elf("a.so")},{"a.so":["a"]})

if __name__=="__main__":
    unittest.main()
