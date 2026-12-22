from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_source_probe as probe

class Qpr2SourceProbeTests(unittest.TestCase):
    def test_real_patch_inventory(self):
        entries = probe.patch_entries((ROOT / "src/kernel/r800-wearos.patch").read_text())
        self.assertEqual(len(entries), 140)
        self.assertEqual(entries["drivers/input/misc/tizen_detent.c"], "add")
        self.assertEqual(entries["drivers/net/wireless/bcmdhd/dhd_linux.c"], "modify")

    def test_classification(self):
        for operation, present, rc, expected in [
            ("add", False, 0, "new_file_candidate"),
            ("add", False, 1, "new_file_conflict"),
            ("add", True, 1, "existing_file_collision"),
            ("modify", False, 1, "missing_base_file"),
            ("modify", True, 0, "context_matches"),
            ("modify", True, 1, "context_conflict"),
            ("delete", False, 1, "missing_base_file"),
        ]:
            with self.subTest(operation=operation, present=present, rc=rc):
                self.assertEqual(probe.classify(operation, present, rc), expected)

    def test_unsafe_path_rejected(self):
        for header in ("diff --git a/../a b/../a", "diff --git a/a b/b"):
            with self.subTest(header=header):
                with self.assertRaises(ValueError):
                    probe.patch_entries(header + "\n")

    def test_subsystems(self):
        self.assertEqual(probe.subsystem("drivers/video/fbdev/exynos/test.c"), "display_gpu")
        self.assertEqual(probe.subsystem("drivers/net/wireless/bcmdhd/dhd_linux.c"), "wifi")
        self.assertEqual(probe.subsystem("sound/soc/samsung/abox/abox.c"), "audio")
