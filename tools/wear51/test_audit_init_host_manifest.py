"""Synthetic manifest tests; never claim actual AOSP module ownership."""
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import audit_init_host_manifest as audit

SHA = "a" * 40

def manifest(*paths):
    root = ET.Element("manifest")
    for path in paths:
        ET.SubElement(root, "project", name="platform/" + path,
                      path=path, revision=SHA)
    return ET.tostring(root)

class ManifestAuditTests(unittest.TestCase):
    def test_all_seeds_present_without_closure_claim(self):
        result = audit.audit(manifest(*audit.SEEDS))
        self.assertEqual([], result["missing_seed_paths"])
        self.assertEqual(sorted(audit.SEEDS), result["candidate_project_paths"])
        for flag in ("manifest_provenance_verified", "module_ownership_verified",
                     "dependency_closure_verified", "build_executed", "safe_to_flash"):
            self.assertIs(False, result[flag])

    def test_nested_project_wins(self):
        with patch.object(audit, "SEEDS", {"system/core/property_service/sub": ["x"]}):
            result = audit.audit(manifest("system/core", "system/core/property_service"))
        self.assertEqual("system/core/property_service", result["seed_paths"][0]["owner"])

    def test_parent_owner_is_deduplicated(self):
        with patch.object(audit, "SEEDS", {"system/core": ["a"], "system/core/init": ["b"]}):
            result = audit.audit(manifest("system/core"))
        self.assertEqual(["system/core"], result["candidate_project_paths"])

    def test_partial_path_prefix_not_owner(self):
        with patch.object(audit, "SEEDS", {"system/core2": ["x"]}):
            result = audit.audit(manifest("system/core"))
        self.assertEqual(["system/core2"], result["missing_seed_paths"])

    def test_missing_project(self):
        result = audit.audit(manifest("system/core"))
        self.assertIn("build/soong", result["missing_seed_paths"])
        self.assertFalse(result["dependency_closure_verified"])

    def test_invalid_revision(self):
        for rev in ("main", "refs/tags/android-15.0.0_r22", "abc", ""):
            with self.subTest(revision=rev), self.assertRaisesRegex(ValueError, "not pinned"):
                audit.audit(f'<manifest><project name="x" revision="{rev}"/></manifest>')

    def test_duplicate_path(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            audit.audit(manifest("system/core", "system/core"))

    def test_unsafe_paths(self):
        for path in ("/absolute", "x/../y", "x//y", "./x", "x\\y"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                audit.audit(manifest(path))

    def test_unflattened_manifest(self):
        for tag in ("include", "submanifest"):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "flattened"):
                audit.audit(f'<manifest><{tag} name="x"/></manifest>')

    def test_empty_and_invalid_roots(self):
        for xml in ("<manifest/>", "<other/>"):
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                audit.audit(xml)

    def test_implicit_path_and_uppercase_revision(self):
        with patch.object(audit, "SEEDS", {"system/core": ["x"]}):
            result = audit.audit('<manifest><project name="system/core" revision="' + SHA.upper() + '"/></manifest>')
        self.assertEqual(SHA, result["seed_paths"][0]["project"]["revision"])

    def test_verified_25q1_pins_match_without_claiming_lock_ready(self):
        root = ET.fromstring(manifest("system/core", "external/protobuf"))
        for project in root.findall("project"):
            project.set("revision", audit.VERIFIED_PROJECT_PINS[project.get("path")])
        result = audit.audit(ET.tostring(root))
        self.assertEqual([], result["known_25q1_pin_mismatches"])
        self.assertFalse(result["build_lock_ready"])
        self.assertEqual("android-15.0.0_r22", result["baseline_tag"])
        self.assertTrue(any(row["revision_status"] == "MATCH" for row in result["seed_paths"]))

    def test_24q3_core_revision_is_blocked(self):
        root = ET.fromstring(manifest("system/core"))
        root.find("project").set("revision", "8a6fdb1054ceed4b7f55e225b56d6d46110a776f")
        result = audit.audit(ET.tostring(root))
        self.assertEqual("BLOCKED_PIN_MISMATCH", result["status"])
        self.assertEqual(["system/core"], result["known_25q1_pin_mismatches"])
        self.assertFalse(result["build_lock_ready"])

    def test_unverified_project_never_claims_match(self):
        with patch.object(audit, "SEEDS", {"external/synthetic": ["x"]}):
            result = audit.audit(manifest("external/synthetic"))
        row = result["seed_paths"][0]
        self.assertEqual("UNVERIFIED", row["revision_status"])
        self.assertIsNone(row["expected_25q1_revision"])
        self.assertIn("external/synthetic", result["unverified_project_paths"])

    def test_observed_tag_match_is_not_independent_verification(self):
        root = ET.fromstring(manifest("build/soong"))
        root.find("project").set("revision", audit.OBSERVED_PROJECT_PINS["build/soong"])
        result = audit.audit(ET.tostring(root))
        row = next(r for r in result["seed_paths"] if r["candidate_path"] == "build/soong")
        self.assertEqual("OBSERVED_MATCH", row["revision_status"])
        self.assertFalse(result["object_types_verified"])
        self.assertFalse(result["build_lock_ready"])

    def test_observed_tag_mismatch_is_blocked(self):
        result = audit.audit(manifest("build/soong"))
        self.assertEqual("BLOCKED_PIN_MISMATCH", result["status"])
        self.assertEqual(["build/soong"], result["known_25q1_pin_mismatches"])

    def test_inventory_contains_all_nineteen_project_targets(self):
        self.assertEqual(19, len(audit.ALL_PROJECT_PINS))
        self.assertEqual(set(), set(audit.OBSERVED_PROJECT_PINS) & set(audit.VERIFIED_PROJECT_PINS))

    def test_bad_xml(self):
        with self.assertRaises(ET.ParseError):
            audit.audit("<manifest")

if __name__ == "__main__":
    unittest.main(verbosity=2)
