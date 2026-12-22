from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_dsim_timing_prepare as timing

class TimingPrepareTests(unittest.TestCase):
    def fixture(self):
        return ('#include "../dsim.h"\n' + timing.ANCHOR + timing.DECL +
                "\n".join("\t" + old for old, _ in timing.REPLACEMENTS) +
                "\n}\nvoid other(void)\n{\n\tdsim_reg_enable_noncont_clock(id, 1);\n}\n")

    def test_scoped_profile(self):
        result = timing.prepare(self.fixture())
        for token in ("static bool r800_dsim_timing;",
                      "module_param(r800_dsim_timing, bool, 0444)",
                      "lcd_info->id == 0x407052",
                      "lcd_info->mode == DECON_MIPI_COMMAND_MODE",
                      "lcd_info->xres == 360 && lcd_info->yres == 360",
                      "lcd_info->data_lane == 1"):
            self.assertIn(token, result)
        for _, new in timing.REPLACEMENTS:
            self.assertIn(new, result)
        self.assertIn("void other(void)\n{\n\tdsim_reg_enable_noncont_clock(id, 1);", result)
        self.assertNotIn("DSIM_CMD_TE_CTRL0", result)
        self.assertEqual(result.count("#include <linux/moduleparam.h>"), 1)

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            timing.prepare(timing.prepare(self.fixture()))

    def test_changed_context_rejected(self):
        with self.assertRaises(ValueError):
            timing.prepare(self.fixture().replace("int idx;", "int i;"))
        with self.assertRaises(ValueError):
            timing.prepare(self.fixture().replace("dsim_reg_set_cmd_transfer_mode(id, 1);",
                                                 "dsim_reg_set_cmd_transfer_mode(id, 0);"))
