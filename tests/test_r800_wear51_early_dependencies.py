import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_early_dependencies as e


class EarlyDependenciesTests(unittest.TestCase):
    def test_scoped_service_candidates(self):
        raw=b"service apexd-bootstrap /system/bin/apexd --bootstrap\n    disabled\nservice other /system/bin/other\nservice ueventd /system/bin/ueventd\n"
        self.assertEqual([x["name"] for x in e.service_candidates(raw)],["apexd-bootstrap","ueventd"])
        self.assertEqual(e.service_candidates(b"# service apexd /system/bin/apexd\n"),[])

    def test_correlation_rejects_mismatched_head(self):
        with self.assertRaises(ValueError):
            e.correlate({"source_sha":"a"},{"source_sha":"b"},{},{},"a")
