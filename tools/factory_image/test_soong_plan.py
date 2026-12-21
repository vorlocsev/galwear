import unittest
from soong_plan import generate

def lib(path, abi="arm32", needed=()):
    return {"path": path, "abi": abi, "type": "shared_or_pie",
            "soname": path.split("/")[-1], "needed": list(needed)}

class SoongPlanTests(unittest.TestCase):
    def test_candidates(self):
        records = [lib("vendor/lib/a.so", needed=["b.so"]), lib("vendor/lib/b.so")]
        result = generate(records)
        self.assertIn('shared_libs: ["galwear_vendor_lib_b_so"]', result)
        self.assertEqual(result.count("enabled: false"), 2)
        self.assertEqual(result, generate(reversed(records)))

    def test_arm64(self):
        self.assertIn('compile_multilib: "64"', generate([lib("system/lib64/a.so", "arm64")]))

    def test_rejections(self):
        for records in ([], [lib("vendor/lib/a.so", needed=["missing.so"])],
                        [lib("vendor/lib64/a.so")], [lib("../a.so")],
                        [lib("vendor/lib/a-b.so"), lib("vendor/lib/a_b.so")]):
            with self.subTest(records=records), self.assertRaises(ValueError):
                generate(records)

    def test_executable_rejected(self):
        record = lib("vendor/lib/a.so")
        record["interpreter"] = "/system/bin/linker"
        with self.assertRaises(ValueError):
            generate([record])
