import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_cgroup_intake as audit


class CgroupIntakeTests(unittest.TestCase):
    def test_controller_versions_and_profile_counts(self):
        raw=b'{"Cgroups":[{"Controller":"cpu","Path":"/dev/cpuctl"}],"Cgroups2":{"Path":"/sys/fs/cgroup","Controllers":[{"Controller":"memory","Optional":true}]}}'
        result=audit.summarize_json(raw,"cgroups.json")
        self.assertEqual([(x["name"],x["version"]) for x in result["controllers"]],[("cpu",1),("memory",2)])
        self.assertTrue(result["controllers"][1]["optional_literal"])
        self.assertEqual(audit.summarize_json(b'{"Profiles":[{}]}',"task_profiles.json")["profile_counts"],{"Profiles":1})
        with self.assertRaises(ValueError):
            audit.summarize_json(b'{"Cgroups":[],"Cgroups":[]}',"cgroups.json")

    def test_comparison_requires_exact_config_and_non_runtime_evidence(self):
        source="a"*40
        target=b"CONFIG_CGROUPS=y\nCONFIG_CPUSETS=y\n"
        virt=b"# CONFIG_CGROUPS is not set\n"
        inventory={"status":"ORIGINAL_CGROUP_CONFIG_INVENTORY_ONLY","members":{},
                   "effective_merge_verified":False,"safe_to_flash":False}
        rows={base:{"source_sha":source,"partition":base,
                    "status":"ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY",
                    "cgroup_config_inventory":inventory} for base in ("system","vendor")}
        scan={"source_sha":source,"status":"VIRT_WEAR51_INERT_R800_ROOT_VENDOR_DIRECT_IMPORT_SCAN_ONLY",
              "original_import_failures_observed":{},"safe_to_flash":False,"config_sha256":audit.sha(virt)}
        result=audit.compare_configs(target,virt,audit.sha(virt),rows,scan,source)
        self.assertEqual(result["target_enabled_virt_not_enabled"],["CGROUPS","CPUSETS"])
        self.assertFalse(result["cgroup_setup_runtime_verified"])
        self.assertFalse(result["safe_to_flash"])
        with self.assertRaises(ValueError):
            audit.compare_configs(target,virt,"0"*64,rows,scan,source)
