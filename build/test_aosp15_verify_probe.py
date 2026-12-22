import importlib.util
import pathlib
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("verify_probe", pathlib.Path(__file__).with_name("aosp15-verify-probe.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class VerifyProbeTests(unittest.TestCase):
    def test_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "probe"
            p.write_bytes(b"fixture")
            for abi, linker in [("arm32", "/system/bin/linker"), ("arm64", "/system/bin/linker64")]:
                record = dict(abi=abi, interpreter=linker, needed=["libbinder_ndk.so"])
                with patch.object(module, "inspect_dynamic", return_value=record):
                    result = module.verify(p, abi, linker)
                    self.assertEqual(result["abi"], abi)
                    self.assertEqual(result["size"], 7)
                    self.assertEqual(len(result["sha256"]), 64)
                for key, value in [("abi", "x86"), ("interpreter", "/wrong"), ("needed", [])]:
                    with patch.object(module, "inspect_dynamic", return_value={**record, key:value}):
                        with self.assertRaises(ValueError):
                            module.verify(p, abi, linker)
            link = pathlib.Path(tmp) / "link"
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                module.verify(link, "arm64", "/system/bin/linker64")

if __name__ == "__main__":
    unittest.main()
