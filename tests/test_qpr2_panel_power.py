from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_panel_power_prepare as power
import r800_qpr2_panel_power_dt as audit

class PanelPowerTests(unittest.TestCase):
    def fixture(self):
        return (power.MUX + "{\n\tint val;\n\tval = gpio_get_value(res->mux_select);\n}\n"
                + power.RESET + "{\n\tcheck_mux_state(panel);\n}\n"
                + power.POWER + "{\n\tif (on) {\n\t}\n}\n")

    def test_scoped_guards(self):
        result = power.prepare(self.fixture())
        self.assertIn("id == 0x407052", result)
        self.assertIn(power.RESET_GUARD, result)
        self.assertIn(power.POWER_GUARD, result)
        self.assertIn(power.MUX_GUARD, result)
        self.assertLess(result.index(power.POWER_GUARD), result.index("\tif (on) {"))
        self.assertNotIn("regulator_set_voltage", result)

    def test_changed_context_and_duplicate(self):
        with self.assertRaises(ValueError):
            power.prepare(self.fixture().replace("\tcheck_mux_state(panel);", ""))
        with self.assertRaises(ValueError):
            power.prepare(power.prepare(self.fixture()))

    def test_actual_historical_dts(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"r800.dtb"
            subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", str(path),
                            str(ROOT/"src/dt/r800.dts")], check=True,
                           capture_output=True)
            result = audit.inspect(path)
            self.assertEqual(result["missing_required_properties"],
                             ["1p8v-supply", "3p3v-supply", "gpios"])
            self.assertFalse(result["mux_property_present"])
            self.assertFalse(result["safe_to_flash"])
