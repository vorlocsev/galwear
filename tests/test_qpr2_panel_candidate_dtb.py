from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_panel_candidate_dtb as candidate
import r800_qpr2_panel_power_candidates as evidence

class PanelCandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "r800.dtb"
        self.output = self.root / "candidate.dtb"
        subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o",
                        str(self.source), str(ROOT / "src/dt/r800.dts")],
                       check=True, capture_output=True)

    def test_candidate_disabled_and_original_unchanged(self):
        before = self.source.read_bytes()
        report = candidate.build(self.source, self.output)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(evidence.read(self.output, evidence.PANEL, "status", "s"), "disabled")
        self.assertEqual(evidence.cells(self.output, evidence.PANEL, "gpios"), [0x6d, 1, 1])
        self.assertEqual(evidence.cell(self.output, evidence.PANEL, "1p8v-supply"), 0x12c)
        self.assertEqual(evidence.cell(self.output, evidence.PANEL, "3p3v-supply"), 0x12b)
        self.assertFalse(report["safe_to_flash"])
        self.assertFalse(report["boot_test_authorized"])

    def test_existing_destination_rejected(self):
        self.output.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            candidate.build(self.source, self.output)
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_existing_binding_rejected(self):
        subprocess.run(["fdtput", "-t", "x", str(self.source), evidence.PANEL,
                        "1p8v-supply", "12c"], check=True)
        with self.assertRaises(ValueError):
            candidate.build(self.source, self.output)
        self.assertFalse(self.output.exists())
