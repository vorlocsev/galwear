from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_panel_prepare as panel

class PanelPrepareTests(unittest.TestCase):
    def test_preserve_existing_panels(self):
        old = "obj-$(CONFIG_EXYNOS_COMMON_PANEL) += exynos_panel_drv.o panel-boe-wf012fbm.o\n"
        new = panel.panel_kbuild(old)
        self.assertTrue(new.startswith(old))
        self.assertIn("+= panel-samsung-s6e36w3x01.o", new)

    def test_duplicate_rejected(self):
        old = "obj-$(CONFIG_EXYNOS_COMMON_PANEL) += panel-samsung-s6e36w3x01.o\n"
        with self.assertRaises(ValueError):
            panel.panel_kbuild(old)

    def test_missing_mapping_rejected(self):
        with self.assertRaises(ValueError):
            panel.panel_kbuild("obj-y += unrelated.o\n")
