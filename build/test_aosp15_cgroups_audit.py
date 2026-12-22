import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("cgroup_audit", Path(__file__).with_name("aosp15-cgroups-audit.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

class CgroupAuditTests(unittest.TestCase):
    def setUp(self):
        self.cgroups = {"Cgroups": [{"Controller": "cpu", "Path": "/dev/cpuctl"}],
                        "Cgroups2": {"Controllers": [
                            {"Controller": "memory", "Optional": True},
                            {"Controller": "pids"},
                            {"Controller": "future_controller"}]}}
        self.profiles = {"Profiles": [{"Name": "Test", "Actions": [
            {"Name": "JoinCgroup", "Params": {"Controller": "cpu"}},
            {"Name": "SetAttribute", "Params": {"Name": "MemoryHigh"}}]}]}
        self.config = "CONFIG_CGROUP_SCHED=y\nCONFIG_MEMCG=y\n# CONFIG_CGROUP_PIDS is not set\n"

    def test_controller_states(self):
        report = audit.audit(self.cgroups, self.profiles, self.config)
        rows = {r["controller"]: r for r in report["controllers"]}
        self.assertEqual(rows["cpu"]["hierarchy"], 1)
        self.assertEqual(rows["memory"]["hierarchy"], 2)
        self.assertTrue(rows["memory"]["optional"])
        self.assertEqual(rows["pids"]["kconfig_value"], "n")
        self.assertIsNone(rows["future_controller"]["kconfig"])
        self.assertEqual(report["unmapped_controllers"], ["future_controller"])
        self.assertEqual(report["actions"][1]["attribute"], "MemoryHigh")
        self.assertFalse(report["cgroup_runtime_verified"])
        self.assertFalse(report["safe_to_flash"])

    def test_empty_controllers_rejected(self):
        with self.assertRaisesRegex(ValueError, "No controller"):
            audit.audit({}, self.profiles, self.config)

    def test_duplicate_config_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            audit.audit(self.cgroups, self.profiles, self.config + "CONFIG_MEMCG=y\n")

    def test_absent_is_not_enabled(self):
        report = audit.audit(self.cgroups, self.profiles, "")
        self.assertEqual(report["controllers"][0]["kconfig_value"], "absent")
