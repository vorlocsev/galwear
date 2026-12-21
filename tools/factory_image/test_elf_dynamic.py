from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from elf_dynamic import inspect_dynamic

@unittest.skipUnless(shutil.which("cc") and shutil.which("readelf"), "compiler and binutils required")
class DynamicTests(unittest.TestCase):
    def test_real_executable_and_library(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sample.c"
            src.write_text("int sample(void) { return 7; }\n")
            lib = root / "libsample.so"
            subprocess.run(["cc", "-shared", "-fPIC", "-Wl,-soname,libsample.so", str(src), "-o", str(lib)], check=True)
            main = root / "main.c"
            main.write_text("extern int sample(void); int main(void) { return sample(); }\n")
            exe = root / "app"
            subprocess.run(["cc", str(main), "-L" + tmp, "-lsample", "-o", str(exe)], check=True)
            self.assertEqual(inspect_dynamic(lib)["soname"], "libsample.so")
            report = inspect_dynamic(exe)
            self.assertIn("libsample.so", report["needed"])
            self.assertTrue(report["interpreter"])
            self.assertFalse(report["dependencies_resolved"])

    def test_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad"
            path.write_bytes(b"not elf")
            with self.assertRaises(ValueError):
                inspect_dynamic(path)
