from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_mali_audit as mali

class MaliAuditTests(unittest.TestCase):
    def test_select_stock_revision(self):
        cfg = mali.config_values("CONFIG_MALI_T72X=y\n# CONFIG_MALI_R28P0 is not set\nCONFIG_MALI_R29P0=y\nCONFIG_COMPAT=y\n")
        self.assertEqual(mali.active_revision(cfg), "r29p0")
        self.assertEqual(cfg["CONFIG_COMPAT"], "y")
        with self.assertRaises(ValueError):
            mali.active_revision(dict(cfg, CONFIG_MALI_R28P0="y"))
        with self.assertRaises(ValueError):
            mali.active_revision(dict(cfg, CONFIG_MALI_T72X="m"))

    def test_defined_symbol_filter(self):
        self.assertEqual(mali.defined_symbols(
            "  1: 0000000000000000  12 FUNC GLOBAL DEFAULT  1 gpu_dvfs_clock_lock\n"
            "  2: 0000000000000000   0 FUNC GLOBAL DEFAULT UND missing\n"),
            {"gpu_dvfs_clock_lock"})

    def test_dvfs_classification(self):
        base = "case GPU_DVFS_MIN_LOCK:\n if (platform->min_lock <= platform->max_lock) {}\ncase GPU_DVFS_MAX_UNLOCK:"
        self.assertTrue(mali.dvfs_review(base)["min_lock_compared_to_max"])
        self.assertFalse(mali.dvfs_review(base)["nonpositive_max_explicitly_handled"])
        fixed = base.replace("platform->min_lock <=", "platform->max_lock <= 0 || platform->min_lock <=")
        self.assertTrue(mali.dvfs_review(fixed)["nonpositive_max_explicitly_handled"])
        self.assertFalse(mali.dvfs_review(fixed)["thermal_and_frequency_policy_verified"])
