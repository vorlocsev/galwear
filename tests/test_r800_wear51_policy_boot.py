from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_policy_boot as p

class PolicyBoot(unittest.TestCase):
    def test_hash_and_binding_required_before_launch(self):
        raw=struct.pack("<II",0xf97cff8c,8)+b"SE Linux"+struct.pack("<IIII",30,1,8,7)
        inv={"source_sha":"s","factory_sha256":"f","safe_to_flash":False,
             "incomplete_policy_partitions":[],"precompiled_binding":{
             "status":"ORIGINAL_PRECOMPILED_PARTITION_IDS_MATCH_ONLY","partition_ids_matched":True,
             "partition_ids":{k:{"matched":True} for k in ("system","system_ext","product")},
             "original_policy":{"sha256":p.sha(raw)}}}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"original-policy").write_bytes(raw)
            self.assertEqual(p.verified_blob(inv,root),raw)
            (root/"original-policy").write_bytes(raw+b"x")
            with patch.object(p,"observe_boot") as boot:
                r=p.experiment(inv,root,root)
                boot.assert_not_called()
                self.assertFalse(r["policy_loaded"])
                self.assertFalse(r["safe_to_flash"])
            (root/"original-policy").write_bytes(raw)
            inv["precompiled_binding"]["partition_ids"]["product"]["matched"]=False
            with self.assertRaises(ValueError):
                p.verified_blob(inv,root)

if __name__=="__main__":
    unittest.main()
