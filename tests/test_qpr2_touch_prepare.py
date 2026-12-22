from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_touch_prepare as touch

class TouchPrepareTests(unittest.TestCase):
    def test_select_r800(self):
        old = "obj-$(CONFIG_TOUCHSCREEN_ZXT_ZTM620)\t+= zxt_ztm620_ts_renaissance.o\n"
        new = touch.select_driver(old)
        self.assertIn("+= zxt_ztm620_ts.o", new)
        self.assertNotIn("renaissance", new)
        self.assertEqual(touch.select_driver(new), new)

    def test_unknown_mapping_rejected(self):
        with self.assertRaises(ValueError):
            touch.select_driver("obj-y += something.o\n")

    def test_upgrade_block_precedes_operations(self):
        prefix = touch.UPGRADE + "\tint ret;\n"
        marker = '\tdev_info(&client->dev, "%s\\n", __func__);'
        result = touch.inhibit_upgrade(prefix + marker + "\n}\n")
        self.assertLess(result.index("int ret;"), result.index("return false;"))
        self.assertLess(result.index("return false;"), result.index(marker))

    def test_missing_upgrade_rejected(self):
        with self.assertRaises(ValueError):
            touch.inhibit_upgrade("unrelated code")
