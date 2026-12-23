import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_composer_matrix as matrix

class ComposerMatrixTests(unittest.TestCase):
    def test_ranges(self):
        self.assertTrue(matrix.admits_hidl_version("2.1-4", (2,1)))
        self.assertTrue(matrix.admits_hidl_version("2.1", (2,1)))
        self.assertFalse(matrix.admits_hidl_version("2.4", (2,1)))
        self.assertFalse(matrix.admits_hidl_version("3.1-4", (2,1)))
        with self.assertRaises(ValueError):
            matrix.admits_hidl_version("2.4-1", (2,1))

    def test_aidl_not_confused_with_hidl(self):
        candidate = ROOT/"device/samsung/r800/experiments/composer/manifest-candidate.xml"
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            for level, fmt, ver in (("5", "hidl", "2.1-4"), ("8", "hidl", "2.4"), ("202404", "aidl", "3")):
                (root/f"compatibility_matrix.{level}.xml").write_text(
                    f'<compatibility-matrix type="framework" level="{level}">'
                    f'<hal format="{fmt}"><name>{matrix.NAME}</name><version>{ver}</version>'
                    '<interface><name>IComposer</name><instance>default</instance></interface>'
                    '</hal></compatibility-matrix>')
            result = matrix.audit(candidate, root)
            by_level = {r["level"]: r for r in result["matrices"]}
            self.assertTrue(by_level["5"]["candidate_explicit_range_match"])
            self.assertFalse(by_level["8"]["candidate_explicit_range_match"])
            self.assertFalse(by_level["202404"]["candidate_explicit_range_match"])
            self.assertFalse(result["install_enabled"])
            self.assertFalse(result["full_libvintf_check_performed"])
            self.assertFalse(result["safe_to_flash"])
