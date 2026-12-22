from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_panel_power_candidates as candidates

class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dtb = Path(self.temp.name) / "r800.dtb"
        subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", str(self.dtb),
                        str(ROOT/"src/dt/r800.dts")], check=True, capture_output=True)

    def test_historical_cross_references(self):
        r = candidates.inspect(self.dtb)
        self.assertEqual(r["reset_candidate"]["raw_gpio_cells"], [0x6d, 1, 1])
        self.assertEqual(r["supply_candidates"]["1p8v"]["phandle"], 0x12c)
        self.assertEqual(r["supply_candidates"]["3p3v"]["phandle"], 0x12b)
        self.assertFalse(r["candidate_bindings_applied"])
        self.assertFalse(r["original_samsung_source_verified"])
        self.assertFalse(r["safe_to_flash"])

    def test_inconsistent_panel_reference_rejected(self):
        subprocess.run(["fdtput", "-t", "x", str(self.dtb), candidates.PANEL,
                        "lcd_info", "6d"], check=True)
        with self.assertRaises(ValueError):
            candidates.inspect(self.dtb)

    def test_invalid_supply_range_rejected(self):
        subprocess.run(["fdtput", "-t", "x", str(self.dtb), candidates.PMIC+"/LDO20",
                        "regulator-max-microvolt", "1b7740"], check=True)
        with self.assertRaises(ValueError):
            candidates.inspect(self.dtb)
