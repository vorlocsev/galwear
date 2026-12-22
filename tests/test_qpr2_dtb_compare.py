from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_dtb_compare as compare

@unittest.skipUnless(shutil.which("dtc") and shutil.which("fdtget"), "device-tree-compiler unavailable")
class Qpr2DtbTests(unittest.TestCase):
    def compile(self, root, name, model, unique):
        source = root / (name + ".dts")
        dtb = root / (name + ".dtb")
        source.write_text('/dts-v1/; / { model = "' + model + '"; compatible = "samsung,exynos9110"; '
                          'active { compatible = "' + unique + '"; }; '
                          'off { status = "disabled"; child { compatible = "test,disabled"; }; }; };')
        subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", str(dtb), str(source)], check=True)
        return dtb

    def test_compiled_board_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pixel = compare.inspect(self.compile(root, "pixel", "Pixel fixture", "test,pixel"))
            r800 = compare.inspect(self.compile(root, "r800", "GALILEO-LARGE-BT", "test,r800"))
            r = compare.compare(pixel, r800)
            self.assertEqual(r["common_enabled_compatible"], ["samsung,exynos9110"])
            self.assertEqual(r["r800_only_enabled_compatible"], ["test,r800"])
            self.assertEqual(r["pixel_only_enabled_compatible"], ["test,pixel"])
            self.assertFalse(r800["compatible"]["test,disabled"][0]["enabled"])
            self.assertFalse(r["safe_to_flash"])

    def test_invalid_header(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.dtb"
            path.write_bytes(b"bad")
            with self.assertRaises(ValueError):
                compare.inspect(path)
