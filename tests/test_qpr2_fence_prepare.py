from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_fence_prepare as fence

class FencePrepareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.historical = (ROOT / "src/kernel/r800-wearos.patch").read_text()

    def test_select_only_fence_changes(self):
        patch = fence.subset(self.historical)
        self.assertEqual(patch.count("diff --git "), 3)
        self.assertEqual(sum(line.startswith("@@ ") for line in patch.splitlines()), 5)
        for token in ("decon_reserve_release_fences", "decon_install_release_fences",
                      "decon_cancel_release_fences", "copy_to_user", "fd_install"):
            self.assertIn(token, patch)
        for token in ("r800_keep_panel_on", "r800_bus_caps", "r800_te_off_in_doze",
                      "r800_dsim_te_gate"):
            self.assertNotIn(token, patch)

    def test_missing_hunk_rejected(self):
        with self.assertRaises(ValueError):
            fence.subset(self.historical.replace("@@ -3049,14", "@@ -3050,14"))

    def test_incomplete_patch_rejected(self):
        with self.assertRaises(ValueError):
            fence.subset("")
