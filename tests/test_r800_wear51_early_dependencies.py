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


    def test_exact_inode_is_not_directory_enumeration(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        with patch.object(e,"command",return_value=SimpleNamespace(
                stdout="Inode: 42   Type: regular    Mode:  0755\nUser: 0 Group: 0 Size: 1048576\n",
                stderr="")) as call:
            row=e.exact_inode("debugfs","image","/system/bin/apexd")
            self.assertEqual(row,{"status":"EXACT_INODE_OBSERVED","inode":42,
                                  "type":"regular","bytes":1048576})
            call.assert_called_once_with("debugfs","image","stat /system/bin/apexd")
        with patch.object(e,"command",return_value=SimpleNamespace(stdout="",stderr="File not found")):
            self.assertEqual(e.exact_inode("debugfs","image","/system/bin/apexd")["status"],
                             "ABSENT_AT_SELECTED_PATH")
        with patch.object(e,"command",return_value=SimpleNamespace(stdout="",stderr="unknown error")):
            with self.assertRaises(ValueError):
                e.exact_inode("debugfs","image","/system/bin/apexd")

    def test_binary_inventory_uses_only_fixed_paths(self):
        from unittest.mock import patch
        empty={"status":"DIRECTORY_OBSERVED","entries":{}}
        parent={"status":"EXACT_INODE_OBSERVED","inode":42,"type":"directory","bytes":4096}
        absent={"status":"ABSENT_AT_SELECTED_PATH"}
        def inode(tool,image,path):
            return parent if path in ("/system/bin","/bin") else absent
        with patch.object(e,"list_directory",return_value=empty) as listing, \
                patch.object(e,"exact_inode",side_effect=inode) as exact:
            result=e.inspect_system_members("debugfs","image",None)
            self.assertEqual([x.args[2] for x in listing.call_args_list],list(e.RC_DIRS))
            self.assertEqual(exact.call_count,8)
            self.assertEqual(len(result["executables"]),6)
            self.assertFalse(result["apex_activated"])
            self.assertFalse(result["safe_to_flash"])
