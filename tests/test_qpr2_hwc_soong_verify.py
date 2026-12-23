import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"build"))
import r800_qpr2_hwc_soong_verify as check

class HwcSoongVerifyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.out = self.root/"out"
        self.path = self.out/"soong/.intermediates/vendor/galwear/r800-hwc-probe"/check.MODULE/"android_vendor_arm_shared"/check.LIBRARY
        self.path.parent.mkdir(parents=True)
        self.manifest = self.root/"manifest.xml"
        self.manifest.write_text("<manifest/>")
        self.c = self.root/"fixture.c"
        self.c.write_text("int HMI = 1;\n")

    def build(self, cc):
        dep = self.root/"liblog.so"
        subprocess.run([cc,"-shared","-fPIC","-nostdlib","-Wl,-soname,liblog.so",
                        str(self.c),"-o",str(dep)],check=True)
        subprocess.run([cc,"-shared","-fPIC","-nostdlib",
                        "-Wl,-soname,hwcomposer.r800.so","-Wl,--no-as-needed",
                        str(self.c),"-L"+str(self.root),"-llog","-o",str(self.path)],check=True)

    def test_arm32_elf(self):
        self.build("arm-linux-gnueabi-gcc")
        r=check.verify(self.out,self.manifest,"fixture")
        self.assertEqual(len(r["verified_elf_outputs"]),1)
        self.assertFalse(r["safe_to_flash"])

    def test_wrong_abi(self):
        self.build("aarch64-linux-gnu-gcc")
        with self.assertRaisesRegex(ValueError,"architecture"):
            check.verify(self.out,self.manifest,"fixture")

    def test_unexpected_installation(self):
        self.build("arm-linux-gnueabi-gcc")
        installed=self.out/"target/product/fixture/vendor/lib/hw"/check.LIBRARY
        installed.parent.mkdir(parents=True)
        shutil.copyfile(self.path,installed)
        with self.assertRaisesRegex(ValueError,"installation"):
            check.verify(self.out,self.manifest,"fixture")
