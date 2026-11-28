"""Synthetic tests for ART probe paths and namespace construction."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_art_probe as probe

def objects():
    names={probe.LINKER:"ld-android.so",probe.DEX:None,probe.STUB:"ld-android.so",
           "runtime:/lib/bionic/libc.so":"libc.so","runtime:/lib/bionic/libm.so":"libm.so",
           "runtime:/lib/bionic/libdl.so":"libdl.so","art:/lib/libbase.so":"libbase.so",
           "system:/system/lib/libbase.so":"libbase.so","statsd:/lib/libstatspull.so":"libstatspull.so",
           "statsd:/lib/libstatssocket.so":"libstatssocket.so"}
    return {k:{"soname":v} for k,v in names.items()}

class ArtProbeTests(unittest.TestCase):
    def test_separate_locations(self):
        self.assertEqual(probe.guest_path("art:/lib/libbase.so"),"/apex/com.android.art/lib/libbase.so")
        self.assertEqual(probe.guest_path("system:/system/lib/libbase.so"),"/system/lib/libbase.so")

    def test_reject_paths(self):
        for key in ("host:/lib/a.so","art:/lib/../a.so","system:/lib/a.so","runtime:/bin/evil.so"):
            with self.subTest(key=key),self.assertRaises(ValueError):
                probe.guest_path(key)

    def test_config_preserves_namespaces(self):
        cfg=probe.config(objects())
        self.assertIn("namespace.default.search.paths = /apex/com.android.art/lib\n",cfg)
        self.assertIn("namespace.system.search.paths = /system/lib\n",cfg)
        self.assertIn("namespace.default.link.statsd.shared_libs = libstatspull.so:libstatssocket.so\n",cfg)
        self.assertIn("namespace.default.link.system.shared_libs = libbase.so\n",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)

    def test_optional_original_i18n_namespace(self):
        data=objects()
        self.assertNotIn("namespace.i18n.",probe.config(data))
        data["i18n:/lib/libicu.so"]={"soname":"libicu.so"}
        cfg=probe.config(data)
        self.assertEqual(probe.guest_path("i18n:/lib/libicu.so"),"/apex/com.android.i18n/lib/libicu.so")
        self.assertIn("namespace.default.link.i18n.shared_libs = libicu.so\n",cfg)
        self.assertIn("namespace.i18n.search.paths = /apex/com.android.i18n/lib\n",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        with self.assertRaises(ValueError):
            probe.guest_path("i18n:/lib/../libicu.so")

    def test_optional_nnapi_namespace(self):
        data=objects()
        self.assertNotIn("namespace.neuralnetworks.",probe.config(data))
        data["neuralnetworks:/lib/libneuralnetworks.so"]={"soname":"libneuralnetworks.so"}
        cfg=probe.config(data,vm_oat=True)
        self.assertEqual(probe.guest_path("neuralnetworks:/lib/libneuralnetworks.so"),"/apex/com.android.neuralnetworks/lib/libneuralnetworks.so")
        self.assertIn("namespace.default.link.neuralnetworks.shared_libs = libneuralnetworks.so\n",cfg)
        self.assertIn("namespace.neuralnetworks.search.paths = /apex/com.android.neuralnetworks/lib\n",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        with self.assertRaises(ValueError):
            probe.guest_path("neuralnetworks:/lib64/libneuralnetworks.so")

    def test_system_vm_imports_only_needed_unique_apex_providers(self):
        data=objects()
        data["system:/system/lib/libharfbuzz_ng.so"]={"soname":"libharfbuzz_ng.so","needed":["libicu.so","libc.so","libstatspull.so","libambiguous.so"]}
        data["i18n:/lib/libicu.so"]={"soname":"libicu.so"}
        data["i18n:/lib/libicuuc.so"]={"soname":"libicuuc.so"}
        data["i18n:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        data["neuralnetworks:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        baseline=probe.config(data)
        self.assertNotIn("namespace.system.link.i18n.",baseline)
        cfg=probe.config(data,vm_oat=True)
        self.assertIn("namespace.system.links = runtime,i18n,statsd\n",cfg)
        self.assertIn("namespace.system.link.i18n.shared_libs = libicu.so\n",cfg)
        self.assertIn("namespace.system.link.statsd.shared_libs = libstatspull.so\n",cfg)
        self.assertNotIn("namespace.system.link.neuralnetworks.",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)

    def test_public_preloads_link_only_unique_staged_apex_sonames(self):
        data=objects()
        data["i18n:/lib/libicui18n.so"]={"soname":"libicui18n.so"}
        data["i18n:/lib/libicuuc.so"]={"soname":"libicuuc.so"}
        data["neuralnetworks:/lib/libneuralnetworks.so"]={"soname":"libneuralnetworks.so"}
        data["i18n:/lib/libprivate.so"]={"soname":"libprivate.so"}
        data["i18n:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        data["neuralnetworks:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        cfg=probe.config(data,vm_oat=True,public_preloads=(
            "libicui18n.so","libicuuc.so","libneuralnetworks.so","libambiguous.so","libc.so","libmissing.so"))
        self.assertIn("namespace.system.link.i18n.shared_libs = libicui18n.so:libicuuc.so\n",cfg)
        self.assertIn("namespace.system.link.neuralnetworks.shared_libs = libneuralnetworks.so\n",cfg)
        with self.assertRaises(ValueError):
            probe.config(data,public_preloads=("libicuuc.so",))
        with self.assertRaises(ValueError):
            probe.config(data,vm_oat=True,public_preloads=("../libbad.so",))

    def test_system_imports_only_unique_public_art_sonames(self):
        data=objects()
        data["art:/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        data["art:/lib/libprivate.so"]={"soname":"libprivate.so"}
        data["art:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        data["i18n:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        public=("libnativehelper.so","libambiguous.so","libbase.so","libc.so")
        cfg=probe.config(data,vm_oat=True,public_preloads=public)
        self.assertIn("namespace.system.links = runtime,default\n",cfg)
        self.assertIn("namespace.system.link.default.shared_libs = libnativehelper.so\n",cfg)
        self.assertNotIn("namespace.system.link.default.",probe.config(data))
        self.assertNotIn("namespace.system.link.default.",probe.config(data,vm_oat=True))
        data["system:/system/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        self.assertNotIn("namespace.system.link.default.",probe.config(data,vm_oat=True,public_preloads=public))

    def test_vm_apex_peer_links_follow_unique_direct_dependencies(self):
        data=objects()
        data["neuralnetworks:/lib/libneuralnetworks.so"]={
            "soname":"libneuralnetworks.so","needed":["libstatssocket.so","libicu.so","libc.so","libbase.so","libambiguous.so"]}
        data["i18n:/lib/libicu.so"]={"soname":"libicu.so","needed":["libstatspull.so"]}
        data["i18n:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        data["statsd:/lib/libambiguous.so"]={"soname":"libambiguous.so"}
        baseline=probe.config(data)
        self.assertNotIn("namespace.neuralnetworks.link.statsd.",baseline)
        self.assertNotIn("namespace.i18n.link.statsd.",baseline)
        cfg=probe.config(data,vm_oat=True)
        self.assertIn("namespace.neuralnetworks.links = runtime,system,i18n,statsd\n",cfg)
        self.assertIn("namespace.neuralnetworks.link.statsd.shared_libs = libstatssocket.so\n",cfg)
        self.assertIn("namespace.neuralnetworks.link.i18n.shared_libs = libicu.so\n",cfg)
        self.assertIn("namespace.i18n.link.statsd.shared_libs = libstatspull.so\n",cfg)
        self.assertNotIn("namespace.statsd.link.neuralnetworks.",cfg)
        self.assertNotIn("namespace.neuralnetworks.link.default.",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        data["system:/system/lib/libstatssocket.so"]={"soname":"libstatssocket.so"}
        self.assertNotIn("namespace.neuralnetworks.link.statsd.",probe.config(data,vm_oat=True))

    def test_exported_art_boot_jni_forwarder_has_no_local_library_search(self):
        data=objects()
        data["art:/lib/libjavacore.so"]={"soname":"libjavacore.so"}
        data["art:/lib/libopenjdk.so"]={"soname":"libopenjdk.so"}
        data["art:/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        data["art:/lib/libart.so"]={"soname":"libart.so"}
        data["art:/lib/libprivate.so"]={"soname":"libprivate.so"}
        baseline=probe.config(data)
        self.assertNotIn("com_android_art",baseline)
        cfg=probe.config(data,vm_oat=True)
        self.assertIn("namespace.com_android_art.visible = true\n",cfg)
        self.assertIn("namespace.com_android_art.isolated = true\n",cfg)
        self.assertIn("namespace.com_android_art.search.paths = /apex/com.android.art/.galwear-no-local-search\n",cfg)
        self.assertIn("namespace.com_android_art.links = default\n",cfg)
        self.assertIn("namespace.com_android_art.link.default.shared_libs = libjavacore.so:libnativehelper.so:libopenjdk.so\n",cfg)
        self.assertNotIn("namespace.com_android_art.permitted.paths",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        self.assertIn("namespace.default.search.paths = /apex/com.android.art/lib\n",cfg)
        self.assertNotIn("com_android_art",probe.config(objects(),vm_oat=True))

    def test_icu_jni_forwarding_uses_unique_original_provider(self):
        data=objects()
        data["art:/lib/libjavacore.so"]={"soname":"libjavacore.so"}
        data["art:/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        data["i18n:/lib/libicu_jni.so"]={"soname":"libicu_jni.so","needed":["libnativehelper.so"]}
        data["i18n:/lib/libprivate.so"]={"soname":"libprivate.so"}
        cfg=probe.config(data,vm_oat=True)
        self.assertIn("namespace.com_android_art.links = default,i18n\n",cfg)
        self.assertIn("namespace.com_android_art.link.i18n.shared_libs = libicu_jni.so\n",cfg)
        self.assertIn("namespace.i18n.link.default.shared_libs = libnativehelper.so\n",cfg)
        self.assertNotIn("namespace.com_android_art",probe.config(data))
        data["art:/lib/libicu_jni.so"]={"soname":"libicu_jni.so"}
        self.assertNotIn("namespace.com_android_art.link.i18n.",probe.config(data,vm_oat=True))
        del data["i18n:/lib/libicu_jni.so"]
        self.assertIn("namespace.com_android_art.link.default.shared_libs = libicu_jni.so:libjavacore.so:libnativehelper.so\n",probe.config(data,vm_oat=True))

    def test_vm_oat_export_is_scoped_to_private_boot_directory(self):
        baseline=probe.config(objects())
        self.assertNotIn("namespace.system.visible",baseline)
        self.assertNotIn("permitted.paths",baseline)
        cfg=probe.config(objects(),vm_oat=True)
        self.assertIn("namespace.system.visible = true\n",cfg)
        self.assertIn("namespace.system.permitted.paths = /data/arm\n",cfg)
        self.assertEqual(cfg.replace("namespace.system.visible = true\n","").replace("namespace.system.permitted.paths = /data/arm\n",""),baseline)
        self.assertNotIn("allow_all_shared_libs",cfg)

    def test_zygote_linker_section_is_separate_and_scoped(self):
        data=objects()
        # app_process32 has its own graph, without the ART compiler executable.
        del data[probe.DEX]
        data[probe.ZYGOTE_ROOT]={"soname":None,"needed":["libandroid_runtime.so","libc.so"]}
        data["system:/system/lib/libandroid_runtime.so"]={"soname":"libandroid_runtime.so","needed":["libnativehelper.so","libicu.so"]}
        data["art:/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        data["i18n:/lib/libicu.so"]={"soname":"libicu.so"}
        cfg=probe.zygote_config(data)
        self.assertIn("dir.system = /system/bin\n[system]\n",cfg)
        self.assertIn("namespace.default.search.paths = /system/lib\n",cfg)
        self.assertIn("namespace.default.link.art.shared_libs = libnativehelper.so\n",cfg)
        self.assertIn("namespace.default.link.i18n.shared_libs = libicu.so\n",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        self.assertEqual(probe.guest_path(probe.ZYGOTE_ROOT),"/system/bin/app_process32")
        data[probe.DEX]={"soname":None}
        with self.assertRaisesRegex(ValueError,"Invalid Zygote provider SONAME"):
            probe.zygote_config(data)

    def test_app_tool_art_imports_are_observed_and_scoped(self):
        data=objects()
        del data[probe.DEX]
        data[probe.ZYGOTE_ROOT]={"soname":None,"needed":["libc.so"]}
        data["art:/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        data["art:/lib/libart.so"]={"soname":"libart.so"}
        data["art:/lib/libprivate.so"]={"soname":"libprivate.so"}
        data["art:/lib/libartpalette.so"]={"soname":"libartpalette.so"}
        data["system:/system/lib/libartpalette-system.so"]={"soname":"libartpalette-system.so"}
        self.assertNotIn("namespace.default.link.art.",probe.zygote_config(data))
        cfg=probe.zygote_config(data,app_tool=True)
        self.assertIn("namespace.default.link.art.shared_libs = libart.so:libnativehelper.so\n",cfg)
        self.assertIn("namespace.art.link.default.shared_libs = libartpalette-system.so\n",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        data["i18n:/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        self.assertIn("namespace.default.link.art.shared_libs = libart.so\n",probe.zygote_config(data,app_tool=True))

    def test_app_tool_system_facade_forwards_only_original_preloads(self):
        data=objects()
        del data[probe.DEX]
        data[probe.ZYGOTE_ROOT]={"soname":None,"needed":["libc.so"]}
        data["system:/system/lib/libandroid.so"]={"soname":"libandroid.so"}
        data["art:/lib/libnativehelper.so"]={"soname":"libnativehelper.so"}
        data["art:/lib/libprivate.so"]={"soname":"libprivate.so"}
        data["i18n:/lib/libicu.so"]={"soname":"libicu.so"}
        preloads=("libandroid.so","libc.so","libnativehelper.so","libicu.so")
        cfg=probe.zygote_config(data,app_tool=True,public_preloads=preloads)
        self.assertIn("namespace.system.visible = true\n",cfg)
        self.assertIn("namespace.system.search.paths = /system/.galwear-no-local-search\n",cfg)
        self.assertIn("namespace.system.links = default,runtime,art,i18n\n",cfg)
        for ns,name in (("default","libandroid.so"),("runtime","libc.so"),("art","libnativehelper.so"),("i18n","libicu.so")):
            self.assertIn("namespace.system.link."+ns+".shared_libs = "+name+"\n",cfg)
        self.assertNotIn("libprivate.so",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        self.assertNotIn("namespace.system.visible",probe.zygote_config(data,app_tool=True))
        with self.assertRaises(ValueError):
            probe.zygote_config(data,public_preloads=preloads)
        data["art:/lib/libicu.so"]={"soname":"libicu.so"}
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            probe.zygote_config(data,app_tool=True,public_preloads=preloads)

    def test_app_tool_art_facade_preserves_single_owner(self):
        data=objects()
        del data[probe.DEX]
        data[probe.ZYGOTE_ROOT]={"soname":None,"needed":["libc.so"]}
        for name in (*probe.APP_BOOT_JNI,"libnativehelper.so","libprivate.so"):
            data["art:/lib/"+name]={"soname":name}
        data["i18n:/lib/libicu_jni.so"]={"soname":"libicu_jni.so","needed":["libnativehelper.so"]}
        cfg=probe.zygote_config(data,app_tool=True,boot_jni=True)
        self.assertIn("namespace.com_android_art.visible = true\n",cfg)
        self.assertIn("namespace.com_android_art.links = art,i18n\n",cfg)
        self.assertIn("namespace.com_android_art.link.i18n.shared_libs = libicu_jni.so\n",cfg)
        self.assertIn("namespace.i18n.link.art.shared_libs = libnativehelper.so\n",cfg)
        self.assertIn("namespace.com_android_art.link.art.shared_libs = "+":".join(sorted((*probe.APP_BOOT_JNI,"libnativehelper.so")))+"\n",cfg)
        self.assertNotIn("libprivate.so",cfg)
        self.assertNotIn("namespace.com_android_art.",probe.zygote_config(data,app_tool=True))
        data["art:/lib/libicu_jni.so"]={"soname":"libicu_jni.so"}
        with self.assertRaises(ValueError):
            probe.zygote_config(data,app_tool=True,boot_jni=True)

    def test_app_property_literals_do_not_invent_effective_abi(self):
        from unittest.mock import patch
        raw=b"ro.product.cpu.abi=armeabi-v7a\nro.product.cpu.abilist64=\nro.system.product.cpu.abilist32=armeabi-v7a,armeabi\n# ro.product.cpu.abilist32=bad\n"
        with patch.object(probe,"ext4_member",side_effect=lambda tool,image,path,limit,workspace:raw if path=="/system/build.prop" else None):
            result=probe.app_property_literals({"system":("tool","image","workspace")})
        self.assertEqual(result["unique_values"]["ro.product.cpu.abilist64"],"")
        self.assertNotIn("ro.product.cpu.abilist32",result["unique_values"])
        self.assertEqual(result["unique_values"]["ro.system.product.cpu.abilist32"],"armeabi-v7a,armeabi")
        self.assertFalse(result["effective_properties_verified"])
        self.assertFalse(result["property_area_initialized"])

    def test_readonly_property_fixture_layout_and_sandbox(self):
        import struct
        import tempfile
        report={"status":"SYSTEM_PROPERTY_LITERALS_ONLY","conflicts":[],
                "unique_values":{"ro.system.product.cpu.abilist32":"armeabi-v7a,armeabi",
                                 "ro.system.product.cpu.abilist64":"",
                                 "ro.dalvik.vm.native.bridge":"0"}}
        values=probe.selected_system_property_fixture(report)
        self.assertEqual(values["ro.product.cpu.abilist32"],"armeabi-v7a,armeabi")
        self.assertEqual(values["ro.product.cpu.abilist64"],"")
        raw=probe.legacy_readonly_property_area(values)
        self.assertEqual(len(raw),probe.PROPERTY_AREA_BYTES)
        self.assertEqual(struct.unpack_from("<2I",raw,8),(0x504f5250,0xfc6ed0ab))
        def get(off):
            return struct.unpack_from("<I",raw,128+off)[0]
        for name,value in values.items():
            parent=0
            for token in name.encode().split(b"."):
                node=get(parent+16)
                while node:
                    length=get(node)
                    existing=raw[128+node+20:128+node+20+length]
                    if existing==token:
                        break
                    node=get(node+(8 if (len(token),token)<(length,existing) else 12))
                self.assertNotEqual(node,0)
                parent=node
            info=get(parent+4)
            self.assertNotEqual(info,0)
            self.assertEqual(get(info)>>24,len(value))
            self.assertEqual(raw[128+info+4:128+info+4+len(value)],value.encode())
        self.assertEqual(raw,probe.legacy_readonly_property_area(dict(reversed(list(values.items())))))
        with self.assertRaises(ValueError):
            probe.legacy_readonly_property_area({"persist.bad":"1"})
        with self.assertRaises(ValueError):
            probe.legacy_readonly_property_area({"ro.foo.bar":"x"*92})
        with tempfile.TemporaryDirectory() as tmp:
            guest=Path(tmp)
            target=guest/probe.PROPERTY_FIXTURE.lstrip("/")
            target.parent.mkdir()
            target.write_bytes(raw)
            target.chmod(0o444)
            args=probe.app_process_arguments()
            cmd=probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,app_tool=True,property_fixture=True)
            self.assertIn("--unshare-all",cmd)
            self.assertIn("--cap-drop",cmd)
            self.assertIn("/dev/__properties__",cmd)
            self.assertNotIn("--bind",cmd)
            self.assertNotIn("/dev/__properties__",probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,app_tool=True))
            with self.assertRaises(ValueError):
                probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,property_fixture=True)
        report["conflicts"]=["ro.system.product.cpu.abilist32"]
        with self.assertRaises(ValueError):
            probe.selected_system_property_fixture(report)

    def test_framework_version_properties_use_original_literals_only(self):
        import tempfile
        report={"status":"SYSTEM_PROPERTY_LITERALS_ONLY","conflicts":[],
                "unique_values":{"ro.system.product.cpu.abilist32":"armeabi-v7a,armeabi",
                    "ro.system.product.cpu.abilist64":"","ro.dalvik.vm.native.bridge":"0",
                    "ro.build.version.all_codenames":"REL","ro.build.version.codename":"REL",
                    "ro.build.version.release":"15","ro.build.version.sdk":"35",
                    "ro.build.id":"BW1A.251005.003.W1"}}
        chosen=probe.selected_framework_property_fixture(report)
        self.assertEqual(chosen["ro.build.version.all_codenames"],"REL")
        self.assertNotIn("ro.build.version.all_codenames",probe.selected_system_property_fixture(report))
        self.assertNotIn("ro.product.model",chosen)
        raw=probe.legacy_readonly_property_area(chosen)
        with tempfile.TemporaryDirectory() as tmp:
            guest=Path(tmp)
            target=guest/probe.VERSION_PROPERTY_FIXTURE.lstrip("/")
            target.parent.mkdir()
            target.write_bytes(raw)
            target.chmod(0o444)
            args=probe.app_process_arguments(framework=True)
            cmd=probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,
                app_tool=True,property_fixture=True,framework=True,version_properties=True)
            self.assertIn(str(target),cmd)
            self.assertNotIn(str(guest/probe.PROPERTY_FIXTURE.lstrip("/")),cmd)
            self.assertNotIn("--bind",cmd)
            with self.assertRaises(ValueError):
                probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,version_properties=True)
        self.assertEqual(probe.case_file_limit("app-process-framework-version"),64*1024**2)
        del report["unique_values"]["ro.build.version.all_codenames"]
        with self.assertRaises(ValueError):
            probe.selected_framework_property_fixture(report)
        row={"status":"REVIEW_REQUIRED","exit_code":134,"timeout":False,"output_capped":False,
             "logdw_records":[{"message":"Landroid/os/Build$VERSION; ArrayIndexOutOfBoundsException: length=0; index=0 at RuntimeInit.getDefaultUserAgent"}]}
        self.assertTrue(probe.needs_framework_version(row))
        self.assertFalse(probe.needs_framework_version(dict(row,logdw_records=[{"message":"Binder unavailable"}])))
        self.assertFalse(probe.needs_framework_version(dict(row,timeout=True)))

    def test_app_framework_is_fixed_and_original(self):
        import tempfile
        from unittest.mock import patch
        base=probe.app_classpath()
        self.assertEqual(probe.app_classpath(framework=True),base+[probe.APP_FRAMEWORK_JAR])
        row={"status":"REVIEW_REQUIRED","exit_code":134,"timeout":False,"output_capped":False,
             "stderr_tail":"Unable to find class com/android/internal/os/ApplicationSharedMemory"}
        self.assertTrue(probe.needs_framework(row))
        self.assertFalse(probe.needs_framework(dict(row,stderr_tail="other error")))
        self.assertFalse(probe.needs_framework(dict(row,output_capped=True)))
        self.assertEqual(probe.case_file_limit("app-process-framework"),64*1024**2)
        with tempfile.TemporaryDirectory() as tmp:
            guest=Path(tmp)
            raw=b"original jar fixture"
            info={"kind":"JAR_DEX_HEADER_INVENTORY_ONLY","dex_entries":["classes.dex"],"sha256":probe.sha(raw)}
            with patch.object(probe,"ext4_member",return_value=raw) as reader,patch.object(probe,"classify",return_value=info):
                staged=probe.stage_app_framework({"system":("tool","image","workspace")},guest)
                reader.assert_called_once_with("tool","image",probe.APP_FRAMEWORK_JAR,probe.MAX_MEMBER,"workspace")
                self.assertEqual(staged["sha256"],probe.sha(raw))
            self.assertEqual((guest/probe.APP_FRAMEWORK_JAR.lstrip("/")).read_bytes(),raw)
            prop=guest/probe.PROPERTY_FIXTURE.lstrip("/")
            prop.parent.mkdir()
            prop.write_bytes(bytes(probe.PROPERTY_AREA_BYTES))
            prop.chmod(0o444)
            args=probe.app_process_arguments(framework=True)
            cmd=probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,
                                      app_tool=True,property_fixture=True,framework=True)
            self.assertIn("BOOTCLASSPATH="+":".join(probe.app_classpath(framework=True)),cmd)
            self.assertIn("-Xbootclasspath:"+":".join(probe.app_classpath(framework=True)),args)
            self.assertNotIn("--zygote",args)
            self.assertNotIn("--bind",cmd)
            with self.assertRaises(ValueError):
                probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,app_tool=True,framework=True)

    def test_app_process_tool_fixed_non_zygote_command(self):
        from r800_wear51_java_fixture import CLASS, MARKER
        from r800_wear51_art_boot_probe import boot_classpath
        args=probe.app_process_arguments()
        self.assertEqual(args[0],"/system/bin/app_process32")
        self.assertEqual(args[-1],CLASS)
        self.assertIn("-Xint",args)
        self.assertNotIn("--zygote",args)
        self.assertNotIn("--start-system-server",args)
        cmd=probe.sandbox_command("/host/qemu","bwrap",Path("/private/guest"),"/private/log",args,app_tool=True)
        self.assertIn("BOOTCLASSPATH="+":".join(boot_classpath(include_icu=True)),cmd)
        self.assertIn("ANDROID_I18N_ROOT=/apex/com.android.i18n",cmd)
        self.assertNotIn("--bind",cmd)
        with self.assertRaises(ValueError):
            probe.sandbox_command("/host/qemu","bwrap",Path("/private/guest"),"/private/log",args+["--zygote"],app_tool=True)
        ev=lambda rc,out,err:probe.evaluate_case("app-process-tool",rc,out,err,[],False,False,{})[0]
        self.assertEqual(ev(0,MARKER+"\n",""),"APP_PROCESS_JAVA_MARKER_PASS")
        self.assertEqual(ev(0,"",""),"REVIEW_REQUIRED")
        self.assertEqual(ev(0,MARKER+"\n","SIGABRT"),"REVIEW_REQUIRED")
        self.assertEqual(ev(1,MARKER+"\n",""),"REVIEW_REQUIRED")

    def test_zygote_linker_list_requires_original_runtime_and_binder(self):
        paths=["/system/lib/libandroid_runtime.so","/system/lib/libbinder.so",
               "/apex/com.android.runtime/lib/bionic/libc.so"]
        out="".join(p.rsplit("/",1)[-1]+" => "+p+" (0x1234)\n" for p in paths)
        staged=dict.fromkeys(paths,"fixture")
        ev=lambda output,rc=0:probe.evaluate_case("zygote-linker-list",rc,output,"",[],False,False,staged)[0]
        self.assertEqual(ev(out),"MARKER_PASS")
        self.assertEqual(ev(out+"libbad.so => not found\n"),"REVIEW_REQUIRED")
        self.assertEqual(ev(out,1),"REVIEW_REQUIRED")
        del staged[paths[1]]
        self.assertEqual(ev(out),"REVIEW_REQUIRED")

    def test_logdw_record(self):
        packet=b"\0"*11+b"\x06dex2oat\0Usage: dex2oat [options]...\0"
        self.assertEqual(probe.decode_log_record(packet),
                         {"priority":6,"tag":"dex2oat","message":"Usage: dex2oat [options]..."})
        self.assertIsNone(probe.decode_log_record(b"bad"))

    def test_usage_error_requires_actual_log(self):
        err=probe.USAGE_ERROR+"\n"
        status,_,_=probe.evaluate_case("dex2oat-help",1,"",err,[],False,False,{})
        self.assertEqual(status,"REVIEW_REQUIRED")
        records=[{"message":"Usage: dex2oat [options]..."}]
        status,_,_=probe.evaluate_case("dex2oat-help",1,"",err,records,False,False,{})
        self.assertEqual(status,"ARGUMENT_HANDLER_OBSERVED")
        status,_,_=probe.evaluate_case("dex2oat-invalid",1,"",err,records,False,False,{})
        self.assertEqual(status,"REVIEW_REQUIRED")
        records.append({"message":"Unknown argument "+probe.INVALID_OPTION})
        status,_,_=probe.evaluate_case("dex2oat-invalid",1,"",err,records,False,False,{})
        self.assertEqual(status,"ARGUMENT_HANDLER_OBSERVED")
        status,_,_=probe.evaluate_case("dex2oat-invalid",132,"",err,records,False,False,{})
        self.assertEqual(status,"REVIEW_REQUIRED")

    def test_linker_list_requires_separate_providers(self):
        paths=["/apex/com.android.art/lib/libart.so","/apex/com.android.art/lib/libc++.so",
               "/system/lib/libc++.so","/apex/com.android.runtime/lib/bionic/libc.so",
               "/apex/com.android.os.statsd/lib/libstatspull.so",
               "/apex/com.android.os.statsd/lib/libstatssocket.so"]
        out="".join(p.rsplit("/",1)[1]+" => "+p+" (0x1234)\n" for p in paths)
        staged=dict.fromkeys(paths,"fixture")
        status,_,_=probe.evaluate_case("linker-list",0,out,"",[],False,False,staged)
        self.assertEqual(status,"MARKER_PASS")
        del staged[paths[1]]
        status,_,_=probe.evaluate_case("linker-list",0,out,"",[],False,False,staged)
        self.assertEqual(status,"REVIEW_REQUIRED")

    def test_proc_tmpfs_stays_private(self):
        cmd=probe.sandbox_command("/host/qemu","bwrap",Path("/private/guest"),
                                  "/private/log",["/apex/com.android.art/bin/dex2oat32"])
        self.assertIn("--unshare-all",cmd)
        self.assertIn("--clearenv",cmd)
        self.assertEqual(cmd[cmd.index("--proc")+1],"/proc")
        self.assertEqual(cmd[cmd.index("--tmpfs")+1],"/tmp")
        self.assertEqual(cmd[cmd.index("--setenv")+1:cmd.index("--setenv")+3],["TMPDIR","/tmp"])
        self.assertNotIn("--bind",cmd)
        self.assertNotIn("--share-net",cmd)
        self.assertEqual(cmd.count("--ro-bind"),3)

    def test_vm_locale_roots_only_on_explicit_vm_command(self):
        args=["/apex/com.android.art/bin/dalvikvm32"]
        baseline=probe.sandbox_command("/host/qemu","bwrap",Path("/private/guest"),"/private/log",args)
        cfg=probe.sandbox_command("/host/qemu","bwrap",Path("/private/guest"),"/private/log",args,vm_data=True)
        for value in ("ANDROID_I18N_ROOT=/apex/com.android.i18n","ANDROID_TZDATA_ROOT=/apex/com.android.tzdata"):
            self.assertIn(value,cfg)
            self.assertNotIn(value,baseline)
            self.assertEqual(cfg[cfg.index(value)-1],"-E")
        self.assertNotIn("--bind",cfg)
        self.assertEqual(cfg[-1],args[0])
        with self.assertRaises(ValueError):
            probe.sandbox_command("/host/qemu","bwrap",Path("/private/guest"),"/private/log",args,Path("/private/output"),vm_data=True)

    def test_property_fsize_comparison_is_bounded_and_specific(self):
        import signal
        from r800_wear51_art_boot_probe import MAX_OUTPUT
        self.assertEqual(probe.case_file_limit("app-process-properties"),probe.LIMIT)
        self.assertEqual(probe.case_file_limit("app-process-properties-fsize"),64*1024**2)
        self.assertEqual(probe.case_file_limit("vm-java"),probe.LIMIT)
        self.assertEqual(probe.case_file_limit("boot-image",Path("/private/out")),MAX_OUTPUT)
        with self.assertRaises(ValueError):
            probe.case_file_limit("app-process-properties-fsize",Path("/private/out"))
        row={"status":"REVIEW_REQUIRED","exit_code":128+signal.SIGXFSZ,"timeout":False,"output_capped":False}
        self.assertTrue(probe.should_compare_fsize(row))
        self.assertTrue(probe.should_compare_fsize(dict(row,exit_code=-signal.SIGXFSZ)))
        for patch in ({"exit_code":134},{"exit_code":0},{"timeout":True},{"output_capped":True},{"status":"APP_PROCESS_JAVA_MARKER_PASS"}):
            self.assertFalse(probe.should_compare_fsize(dict(row,**patch)))
        from r800_wear51_java_fixture import MARKER
        self.assertEqual(probe.evaluate_case("app-process-properties-fsize",0,MARKER+"\n","",[],False,False,{})[0],"APP_PROCESS_JAVA_MARKER_PASS")
        self.assertEqual(probe.evaluate_case("app-process-properties-fsize",0,MARKER+"\n","",[],False,True,{})[0],"REVIEW_REQUIRED")

    def test_boot_output_only_writable_host_bind(self):
        cmd=probe.sandbox_command("/host/qemu","bwrap",Path("/private/guest"),
                                  "/private/log",["/apex/com.android.art/bin/dex2oat32"],
                                  Path("/private/output"))
        self.assertEqual(cmd.count("--bind"),1)
        i=cmd.index("--bind")
        self.assertEqual(cmd[i+1:i+3],["/private/output","/data"])
        self.assertEqual(cmd[cmd.index("--tmpfs")+1],"/tmp")

    def test_classpath_fragment_parse_preserves_order_and_scope(self):
        import r800_wear51_classpath as cp
        def string(key,value):
            raw=value.encode()
            return bytes((key*8+2,len(raw)))+raw
        def entry(path,kind,minimum=""):
            body=string(1,path)+bytes((16,kind))+(string(3,minimum) if minimum else b"")
            return bytes((10,len(body)))+body
        p="/apex/com.android.tethering/javalib/framework-connectivity.jar"
        q="/apex/com.android.tethering/javalib/framework-tethering.jar"
        rows=cp.parse_fragment(entry(p,1)+entry(q,1,"36"),owner="com.android.tethering",boot=True)
        self.assertEqual([r["path"] for r in rows],[p,q])
        self.assertEqual([r["eligible_api35"] for r in rows],[True,False])
        self.assertIsNone(cp.parse_fragment(entry(p,1,"Baklava"),owner="com.android.tethering",boot=True)[0]["eligible_api35"])
        for raw in (entry(p,1)+entry(p,1),entry(p,2),entry("/system/framework/framework.jar",1),b"\x0a\x7f"):
            with self.assertRaises(ValueError):
                cp.parse_fragment(raw,owner="com.android.tethering",boot=True)
        from r800_wear51_java_fixture import build
        self.assertEqual(cp.dex_defined_targets(build()),[])

    def test_connectivity_experiment_requires_original_fragment_and_version_properties(self):
        import tempfile
        from unittest.mock import patch
        row={"status":"REVIEW_REQUIRED","exit_code":134,"timeout":False,"output_capped":False,
             "logdw_records":[{"message":"FATAL EXCEPTION: main\\njava.lang.NoClassDefFoundError: Class not found using the boot class loader"}]}
        self.assertTrue(probe.needs_connectivity(row))
        self.assertFalse(probe.needs_connectivity(dict(row,logdw_records=[])))
        self.assertEqual(probe.app_classpath(framework=True,connectivity=True),
                         probe.app_classpath(framework=True)+list(probe.TETHERING_JARS))
        with self.assertRaises(ValueError):
            probe.app_classpath(connectivity=True)
        owner="com.android.tethering"
        fragment=b"fragment"
        raw={p:p.encode() for p in probe.TETHERING_JARS}
        members={p:{"bytes":len(v),"sha256":probe.sha(v),"dex_entries":["classes.dex"],
                    "defined_targets":{"Landroid/net/TrafficStats;":["classes.dex"]} if p==probe.TETHERING_JARS[1] else {},
                    "bytecode_verified":False} for p,v in raw.items()}
        inventory={"status":"SELECTED_CLASSPATH_FRAGMENTS_ONLY",
                   "tethering_apex":{"status":"ORIGINAL_TETHERING_APEX_STATIC_ONLY"},
                   "fragments":{owner+":/etc/classpaths/bootclasspath.pb":{
                       "status":"ORIGINAL_FRAGMENT_PARSED","sha256":probe.sha(fragment),
                       "entries":[{"path":p,"classpath":"BOOTCLASSPATH","eligible_api35":True} for p in probe.TETHERING_JARS]}},
                   "selected_jar_classes":{p:{"status":"ORIGINAL_CLASS_DEFINITIONS_ONLY",**v} for p,v in members.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            guest=Path(tmp)
            with patch.object(probe,"ext4_member",side_effect=lambda t,i,p,l,w:fragment if p.startswith("/etc/") else raw["/apex/"+owner+p]),patch("r800_wear51_classpath.jar_targets",side_effect=lambda v,p:members[p]):
                self.assertEqual(probe.stage_app_connectivity({owner:("t","i","w")},inventory,guest)["members"],members)
                inventory["fragments"][owner+":/etc/classpaths/bootclasspath.pb"]["entries"].reverse()
                with self.assertRaises(ValueError):
                    probe.stage_app_connectivity({owner:("t","i","w")},inventory,guest)
            prop=guest/probe.VERSION_PROPERTY_FIXTURE.lstrip("/")
            prop.parent.mkdir()
            prop.write_bytes(bytes(probe.PROPERTY_AREA_BYTES))
            prop.chmod(0o444)
            args=probe.app_process_arguments(framework=True,connectivity=True)
            cmd=probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,
                app_tool=True,property_fixture=True,framework=True,version_properties=True,connectivity=True)
            self.assertIn("BOOTCLASSPATH="+":".join(probe.app_classpath(framework=True,connectivity=True)),cmd)
            self.assertNotIn("--bind",cmd)
            with self.assertRaises(ValueError):
                probe.sandbox_command("/host/qemu","bwrap",guest,"/private/log",args,app_tool=True,
                    property_fixture=True,framework=True,connectivity=True)
        self.assertEqual(probe.case_file_limit("app-process-connectivity"),64*1024**2)

    def test_connectivity_jni_namespace_is_local_and_explicit(self):
        data=objects()
        del data[probe.DEX]
        data[probe.ZYGOTE_ROOT]={"soname":None,"needed":["libc.so"]}
        for name in (*probe.APP_BOOT_JNI,"libnativehelper.so"):
            data["art:/lib/"+name]={"soname":name}
        data["i18n:/lib/libicu_jni.so"]={"soname":"libicu_jni.so"}
        data[probe.TETHERING_JNI]={"soname":probe.TETHERING_JNI.rsplit("/",1)[-1],
                                  "needed":["libc.so","libnativehelper.so"]}
        with self.assertRaises(ValueError):
            probe.zygote_config(data,app_tool=True,boot_jni=True)
        cfg=probe.zygote_config(data,app_tool=True,boot_jni=True,connectivity_jni=True)
        self.assertIn("namespace.com_android_tethering.visible = true\n",cfg)
        self.assertIn("namespace.com_android_tethering.search.paths = /apex/com.android.tethering/lib\n",cfg)
        self.assertIn("namespace.com_android_tethering.link.runtime.shared_libs = libc.so\n",cfg)
        self.assertIn("namespace.com_android_tethering.link.art.shared_libs = libnativehelper.so\n",cfg)
        self.assertNotIn("allow_all_shared_libs",cfg)
        self.assertEqual(probe.case_file_limit("app-process-connectivity-jni"),64*1024**2)
        row={"status":"REVIEW_REQUIRED","exit_code":134,"timeout":False,"output_capped":False,
             "stderr_tail":"Error finding ns com_android_tethering for APEX location /apex/com.android.tethering/javalib/framework-connectivity-t.jar"}
        self.assertTrue(probe.needs_connectivity_jni(row))
        self.assertFalse(probe.needs_connectivity_jni(dict(row,stderr_tail="other error")))
        self.assertFalse(probe.needs_connectivity_jni(dict(row,timeout=True)))

    def test_art_source_policy_independent_of_connectivity_paths(self):
        required={"system","runtime","art","statsd"}
        self.assertTrue(probe.art_sources_valid(required))
        self.assertTrue(probe.art_sources_valid(required|{"i18n","neuralnetworks","tzdata"}))
        for missing in required:
            self.assertFalse(probe.art_sources_valid(required-{missing}))
        for extra in ("tethering","unknown"):
            self.assertFalse(probe.art_sources_valid(required|{extra}))
        self.assertEqual(probe.guest_path(probe.TETHERING_JNI),
                         "/apex/com.android.tethering/lib/libframework-connectivity-tiramisu-jni.so")

    def test_missing_statsd(self):
        data=objects()
        del data["statsd:/lib/libstatspull.so"]
        with self.assertRaisesRegex(ValueError,"StatsD"):
            probe.config(data)

if __name__=="__main__":
    unittest.main()
