from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_dsim_prepare as dsim

class DsimPrepareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.historical = (ROOT / "src/kernel/r800-wearos.patch").read_text()

    def test_transport_subset(self):
        patch = dsim.subset(self.historical)
        self.assertEqual(patch.count("diff --git "), 1)
        self.assertEqual(sum(line.startswith("@@ ") for line in patch.splitlines()), 8)
        for token in ("-ETIMEDOUT", "-EMSGSIZE", "goto unblock",
                      "if (!buf || !cnt)", "if (rx_size > cnt)"):
            self.assertIn(token, patch)
        for token in ("r800_dsim_te_gate", "r800_dsim_regs",
                      "dsim_set_panel_power", "IRQ_NOAUTOEN"):
            self.assertNotIn(token, patch)

    def test_missing_hunk(self):
        with self.assertRaises(ValueError):
            dsim.subset(self.historical.replace("@@ -436,14 +454,16 @@", "@@ -437,14 +454,16 @@"))

    def test_duplicate_section(self):
        with self.assertRaises(ValueError):
            dsim.subset(self.historical + "\n" + dsim.subset(self.historical))

    def test_empty_patch(self):
        with self.assertRaises(ValueError):
            dsim.subset("")
