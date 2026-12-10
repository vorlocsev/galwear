import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_rc_adaptation as audit


class RCAdaptationTests(unittest.TestCase):
    def fixture(self):
        source="a"*40
        rc="/etc/init/hw/init.exynos9110.rc"
        cpu="/sys/devices/system/cpu/cpu4/cpufreq/interactive/boost"
        gpu="/sys/devices/platform/11400000.mali/dvfs_governor"
        flags=dict(safe_to_flash=False,commands_executed=False,runtime_sysfs_verified=False,
                   hardware_compatible_verified=False)
        comparison=dict(source_sha=source,status="ORIGINAL_HARDWARE_RC_SOURCES_COMPARED_ONLY",
                        factory_sha256="b"*64,safe_to_flash=False,target_metadata_hints={
                            rc:{**flags,"observations":{
                                cpu:{"status":"CPU_INDEX_OUTSIDE_TARGET_LIMIT"},
                                gpu:{"status":"DT_NODE_NAME_ADDRESS_TEXT_MATCH"}}}})
        drivers=dict(source_sha=source,status="SCOPED_DRIVER_SOURCE_TOKEN_EVIDENCE_ONLY",
                     kernel_base_sha=audit.PINNED_BASE,project_patch_sha256="c"*64,
                     patch_reverse_check_passed=True,tracked_diff_unchanged=True,
                     driver_binding_verified=False,**flags,rows={rc:{
                         gpu:{"attribute":"dvfs_governor","scope":["drivers/gpu/arm/t72x"],
                              "status":"DECLARATION_TOKEN_OBSERVED"}}})
        return comparison,drivers,source,rc,cpu,gpu

    def test_conflict_and_declaration_do_not_approve_commands(self):
        c,d,s,rc,cpu,gpu=self.fixture()
        result=audit.review_matrix(c,d,s)
        self.assertEqual(result["total_references"],2)
        self.assertEqual(result["rows"][rc][cpu]["decision"],"EXCLUDE_TARGET_CPU_CONFLICT")
        self.assertEqual(result["rows"][rc][gpu]["decision"],"REVIEW_DRIVER_BINDING_AND_MODE")
        self.assertEqual(result["approved_reference_count"],0)
        self.assertFalse(result["rows"][rc][gpu]["approved_for_rc"])
        self.assertFalse(result["safe_to_flash"])
        self.assertFalse(result["rc_generated"])

    def test_reject_incomplete_or_mismatched_evidence(self):
        c,d,s,rc,cpu,gpu=self.fixture()
        with self.assertRaises(ValueError):
            audit.review_matrix(c,{**d,"source_sha":"d"*40},s)
        with self.assertRaises(ValueError):
            audit.review_matrix(c,{**d,"rows":{rc:{}}},s)
        with self.assertRaises(ValueError):
            audit.review_matrix(c,{**d,"runtime_sysfs_verified":True},s)

    def test_specific_conflicts_precede_general_review(self):
        self.assertEqual(audit.classify("/sys/class/nanohub/time_sync",{
            "status":"NANOHUB_CONFIG_REVIEW","config_hints":{
                "CONFIG_NANOHUB":"n","CONFIG_PIXEL_WATCH_NANOHUB":"n","CONFIG_SENSORS_SSP":"y"}},None),
            "REPLACE_WITH_TARGET_SENSOR_STACK")
        self.assertEqual(audit.classify("/sys/devices/system/cpu/cpu0/cpufreq/interactive/boost",
            {"status":"CPU_NODE_TEXT_MATCH"},None),"REVIEW_CPU_GOVERNOR_POLICY")
        self.assertEqual(audit.classify("/sys/module/bcmdhd/parameters/firmware_path",
            {"status":"BCMDHD_CONFIG_REVIEW"},{"status":"DECLARATION_TOKEN_OBSERVED"}),
            "REVIEW_TARGET_FIRMWARE_AND_NVRAM")
