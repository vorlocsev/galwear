from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_android15_kconfig as a

class Android15KconfigTests(unittest.TestCase):
    def setUp(self):
        self.base = (ROOT / "src/kernel/r800.config").read_text()
        self.fragment = (ROOT / "src/kernel/r800-android15.config").read_text()

    def test_only_reviewed_settings_changed(self):
        merged = a.prepare(self.base, self.fragment)
        before = {k:v for k,(_,v) in a.entries(self.base).items()}
        after = {k:v for k,(_,v) in a.entries(merged).items()}
        self.assertEqual(after, {**before, **a.ALLOWED})
        report = a.verify(merged, self.fragment)
        self.assertTrue(report["kconfig_verified"])
        self.assertFalse(report["safe_to_flash"])
        self.assertFalse(report["cgroup_runtime_verified"])

    def test_lost_controller_rejected(self):
        merged = a.prepare(self.base, self.fragment)
        for key in a.ALLOWED:
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, "Required built-in"):
                    a.verify(merged.replace(key+"=y", "# "+key+" is not set"), self.fragment)

    def test_extra_fragment_setting_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            a.prepare(self.base, self.fragment+"CONFIG_CGROUP_PIDS=y\n")

    def test_missing_prerequisite_rejected(self):
        with self.assertRaisesRegex(ValueError, "baseline built-in"):
            a.prepare(self.base.replace("CONFIG_IOSCHED_CFQ=y", "# CONFIG_IOSCHED_CFQ is not set"), self.fragment)
