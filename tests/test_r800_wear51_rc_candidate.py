import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_rc_candidate as audit


class RCCandidateTests(unittest.TestCase):
    def test_fixture_inert_and_strict(self):
        self.assertEqual(audit.validate_inert_fixture(b"# comment\n\n")["active_directive_count"],0)
        for raw in (b"on boot\n",b" # comment\n",b"# x\\\n",b"# x\r\n",b"# x\0\n",
                    b"# x\n    write /sys/example 1\n",b"# \xff\n",b"# no newline"):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                audit.validate_inert_fixture(raw)

    def test_legacy_inventory_does_not_authorize_actions(self):
        raw=b"on fs\n    mount_all /vendor/etc/fstab.r800\non boot\n    chmod 0664 /sys/brightness\n"
        report=audit.legacy_directives(raw)
        self.assertEqual(report["counts"]["PARTITION_MOUNT_REVIEW"],1)
        self.assertEqual(report["counts"]["PERMISSION_REVIEW"],1)
        self.assertTrue(all(not r["approved_for_wear51"] for r in report["records"]))

    def test_candidate_requires_complete_non_executable_matrix(self):
        source="a"*40
        rows={"rc":{"a":{"decision":"EXCLUDE_TARGET_CPU_CONFLICT","approved_for_rc":False},
                    "b":{"decision":"REPLACE_WITH_TARGET_SENSOR_STACK","approved_for_rc":False}}}
        matrix={"source_sha":source,"kernel_base_sha":audit.PINNED_BASE,
                "status":"R800_RC_ADAPTATION_REVIEW_ONLY","approved_reference_count":0,
                "safe_to_flash":False,"rc_generated":False,"runtime_verified":False,"commands_executed":False,
                "rows":rows,"counts":{"EXCLUDE_TARGET_CPU_CONFLICT":1,"REPLACE_WITH_TARGET_SENSOR_STACK":1},
                "total_references":2,"factory_sha256":"b"*64,"project_patch_sha256":"c"*64}
        result=audit.candidate_report(matrix,b"# inert\n",b"on boot\n    start helper\n",source)
        self.assertFalse(result["candidate_packaged"])
        self.assertFalse(result["android_init_parser_verified"])
        self.assertFalse(result["safe_to_flash"])
        with self.assertRaises(ValueError):
            audit.candidate_report({**matrix,"total_references":3},b"# inert\n",b"on boot\n",source)
        with self.assertRaises(ValueError):
            audit.candidate_report({**matrix,"approved_reference_count":1},b"# inert\n",b"on boot\n",source)
