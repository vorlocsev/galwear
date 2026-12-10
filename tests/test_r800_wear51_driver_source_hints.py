import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_driver_source_hints as hints


class DriverSourceHintsTests(unittest.TestCase):
    def test_scopes_are_bounded(self):
        self.assertEqual(hints.scope_for("/sys/devices/platform/148e0000.dsim/hbm"),
                         ("hbm",("drivers/video/fbdev/exynos/dpu30",)))
        self.assertIsNone(hints.scope_for("/sys/devices/system/cpu/cpu4/cpufreq/boost"))
        self.assertIsNone(hints.scope_for("/sys/module/bcmdhd/parameters/bad-name"))

    def test_declaration_is_not_runtime_proof(self):
        raw=(b"drivers/video/fbdev/exynos/dpu30/dsim_drv.c:12:static DEVICE_ATTR_RW(hbm);\n"
             b"drivers/video/fbdev/exynos/dpu30/dsim_drv.c:18:int hbm = 0;\n")
        with patch.object(hints.subprocess,"run",return_value=subprocess.CompletedProcess([],0,raw,b"")):
            result=hints.source_hits("/kernel","hbm",("drivers/video/fbdev/exynos/dpu30",))
        self.assertEqual(result["status"],"DECLARATION_TOKEN_OBSERVED")
        self.assertEqual(result["hit_count"],2)
        self.assertTrue(result["hits"][0]["declaration_token"])
        self.assertFalse(result["hits"][1]["declaration_token"])

    def test_empty_and_failed_search_are_distinct(self):
        with patch.object(hints.subprocess,"run",return_value=subprocess.CompletedProcess([],1,b"",b"")):
            self.assertEqual(hints.source_hits("/kernel","hbm",("drivers/video",))["status"],
                             "NOT_OBSERVED_IN_SCOPED_SEARCH")
        with patch.object(hints.subprocess,"run",return_value=subprocess.CompletedProcess([],128,b"",b"error")):
            with self.assertRaises(ValueError):
                hints.source_hits("/kernel","hbm",("drivers/video",))
