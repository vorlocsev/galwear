import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("init_audit", ROOT / "build/aosp15-init-kconfig-audit.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class InitKconfigTests(unittest.TestCase):
    def setUp(self):
        self.contract = json.loads((ROOT / "device/samsung/r800/init-kconfig-contract.json").read_text())
        self.config = (ROOT / "src/kernel/r800.config").read_text()

    def test_baseline(self):
        report = module.audit(self.config, self.contract)
        self.assertTrue(report["first_stage_builtin_passed"])
        self.assertEqual(report["storage_candidates"]["EROFS_FS"], "n")
        self.assertFalse(report["android_init_runtime_verified"])
        self.assertFalse(report["safe_to_flash"])

    def test_required_builtin(self):
        for key in self.contract["first_stage_builtin"]:
            for replacement in ("", "CONFIG_" + key + "=m", "# CONFIG_" + key + " is not set"):
                with self.subTest(key=key, replacement=replacement):
                    text = self.config.replace("CONFIG_" + key + "=y", replacement)
                    self.assertFalse(module.audit(text, self.contract)["first_stage_builtin_passed"])

    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            module.audit(self.config + "\nCONFIG_TMPFS=y\n", self.contract)
