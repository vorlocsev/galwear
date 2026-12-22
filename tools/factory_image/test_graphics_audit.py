import pathlib
import subprocess
import tempfile
import unittest

import graphics_audit as graphics

class GraphicsAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.system = self.root/"system"
        self.vendor = self.root/"vendor"
        for root in (self.system, self.vendor):
            (root/"lib").mkdir(parents=True)
        self.source = self.root/"test.c"
        self.source.write_text("int fixture(void) { return 7; }\n")

    def build(self, path, cc="arm-linux-gnueabi-gcc"):
        subprocess.run([cc, "-shared", "-fPIC", "-nostdlib",
                        "-Wl,-soname,"+path.name, str(self.source),
                        "-o", str(path)], check=True)

    def test_graphics_elf_and_manifest(self):
        self.build(self.vendor/"lib/libmali.so")
        self.build(self.system/"lib/libEGL.so")
        manifest = self.vendor/"etc/vintf/manifest.xml"
        manifest.parent.mkdir(parents=True)
        manifest.write_text('<manifest><hal format="hidl"><name>android.hardware.graphics.composer</name><version>2.4</version><interface><name>IComposer</name><instance>default</instance></interface></hal></manifest>')
        r = graphics.audit({"system": self.system, "vendor": self.vendor})
        self.assertTrue(r["vendor_supplied"])
        self.assertEqual(len(r["graphics_elf"]), 2)
        self.assertTrue(all(x["machine"] == "ARM" and x["elf_class"] == "ELF32" for x in r["graphics_elf"]))
        self.assertEqual(r["graphics_vintf"][0]["versions"], ["2.4"])
        self.assertFalse(r["factory_userspace_abi_verified"])
        self.assertFalse(r["safe_to_flash"])

    def test_same_abi_dependency_candidates(self):
        dep = self.vendor/"lib/libfixture.so"
        self.build(dep)
        target = self.system/"lib/libEGL.so"
        subprocess.run(["arm-linux-gnueabi-gcc", "-shared", "-fPIC", "-nostdlib",
                        str(self.source), "-Wl,--no-as-needed", "-L"+str(dep.parent),
                        "-lfixture", "-o", str(target)], check=True)
        r = graphics.audit({"system": self.system, "vendor": self.vendor})
        self.assertEqual(r["graphics_elf"][0]["same_abi_basename_candidates"]["libfixture.so"], ["vendor:/lib/libfixture.so"])
        self.build(dep, "aarch64-linux-gnu-gcc")
        r = graphics.audit({"system": self.system, "vendor": self.vendor})
        self.assertEqual(r["graphics_elf"][0]["no_candidate_in_supplied_roots"], ["libfixture.so"])

    def test_absent_vendor_and_symlink(self):
        external = self.root/"libmali.so"
        self.build(external)
        (self.system/"lib/libmali.so").symlink_to(external)
        r = graphics.audit({"system": self.system})
        self.assertIn("vendor", r["absent_partitions"])
        self.assertFalse(r["vendor_supplied"])
        self.assertEqual(r["graphics_elf"], [])

    def test_xml_entities_rejected(self):
        p = self.root/"manifest.xml"
        p.write_text('<!DOCTYPE manifest [<!ENTITY x "x">]><manifest/>')
        with self.assertRaises(ValueError):
            graphics.vintf_entries(p)
