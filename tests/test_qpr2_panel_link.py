from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_panel_link as panel

class PanelLinkTests(unittest.TestCase):
    def setUp(self):
        self.source = panel.ANCHOR + "\n\treturn -EINVAL;\n}\n"
        self.header = "extern struct exynos_panel_ops panel_hb120blx01_ops;\n"

    def test_exact_id_registration(self):
        source, header = panel.register(self.source, self.header)
        self.assertIn("panel->lcd_info.id == 0x407052", source)
        self.assertIn("panel->ops = &panel_s6e36w3x01_ops;", source)
        self.assertIn("panel->id_index = 0;", source)
        self.assertNotIn("== 0xffffff", source)
        self.assertIn(panel.EXTERN, header)
        self.assertIn("return -EINVAL;", source)

    def test_duplicate_rejected(self):
        source, header = panel.register(self.source, self.header)
        with self.assertRaises(ValueError):
            panel.register(source, header)

    def test_unknown_context_rejected(self):
        with self.assertRaises(ValueError):
            panel.register("unrelated", self.header)
        with self.assertRaises(ValueError):
            panel.register(self.source, "")
