import json
from pathlib import Path
import unittest
from kernel_config_audit import audit

ROOT = Path(__file__).resolve().parents[2]

class KernelAuditTests(unittest.TestCase):
    def setUp(self):
        self.config = (ROOT / "src/kernel/r800.config").read_text()
        self.baseline = json.loads((ROOT / "device/samsung/r800/kernel-compatibility.json").read_text())

    def test_actual_baseline(self):
        result = audit(self.config, self.baseline)
        self.assertTrue(result["baseline_matches"], result["checks"])
        self.assertFalse(result["android15_compatibility_verified"])

    def test_changed_symbol(self):
        self.assertFalse(audit(self.config.replace("CONFIG_COMPAT=y", "# CONFIG_COMPAT is not set"), self.baseline)["baseline_matches"])

    def test_missing_symbol(self):
        self.assertFalse(audit(self.config.replace("CONFIG_COMPAT=y", ""), self.baseline)["baseline_matches"])

    def test_duplicate_symbol(self):
        with self.assertRaises(ValueError):
            audit(self.config + "\nCONFIG_COMPAT=y\n", self.baseline)
