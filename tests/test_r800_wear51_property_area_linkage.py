import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_property_area_linkage as m

class PropertyLinkage(unittest.TestCase):
    def test_exact_runtime_projection(self):
        source="a"*40
        original={"source_sha":source,"system_sha256":m.SYSTEM_PIN,
                  "status":"WEAR51_MINIMAL_ARM32_RUNTIME_STATIC_ONLY",
                  "minimal_runtime":{"files":{name:{"sha256":"b"*64} for name in m.RUNTIME}},
                  "unrelated": "x"*2000000}
        binding=m.runtime_binding(original,source)
        self.assertLess(len(json.dumps(binding)),16384)
        self.assertEqual(binding["runtime_sha256"],{name:"b"*64 for name in m.RUNTIME})
        self.assertFalse(binding["safe_to_flash"])
        for bad in ({**original,"source_sha":"c"*40},
                    {**original,"system_sha256":"0"*64},
                    {**original,"minimal_runtime":{"files":{}}}):
            with self.assertRaises(ValueError):
                m.runtime_binding(bad,source)

    def test_evidence_reader_keeps_bounds_and_reports_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"binding.json"
            path.write_text('{"ok":true}')
            self.assertEqual(m.evidence_json(path,32),{"ok":True})
            with self.assertRaisesRegex(ValueError,"binding.json bytes=11"):
                m.evidence_json(path,8)
            alias=Path(tmp)/"alias.json"
            alias.symlink_to(path)
            with self.assertRaisesRegex(ValueError,"alias.json"):
                m.evidence_json(alias,32)

if __name__=="__main__":
    unittest.main()
