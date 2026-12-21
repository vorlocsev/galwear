import unittest
from dependency_graph import build_graph

def node(path, abi="arm32", soname=None, needed=()):
    return {"path": path, "abi": abi, "soname": soname,
            "needed": list(needed), "type": "shared_or_pie"}

class GraphTests(unittest.TestCase):
    def test_statuses(self):
        records = [node("app", needed=["a.so", "b.so", "c.so", "d.so"]),
                   node("lib/a", soname="a.so"),
                   node("lib64/a", "arm64", "a.so"),
                   node("lib64/b", "arm64", "b.so"),
                   node("vendor/c", soname="c.so"),
                   node("system/c", soname="c.so")]
        graph = build_graph(records)
        self.assertEqual([e["status"] for e in graph["edges"]],
                         ["unique_candidate", "abi_mismatch", "ambiguous", "missing"])
        self.assertFalse(graph["all_unique_candidates"])
        self.assertFalse(graph["linker_resolution_verified"])
        self.assertEqual(graph, build_graph(list(reversed(records))))

    def test_duplicate_path(self):
        with self.assertRaises(ValueError):
            build_graph([node("a"), node("a")])

    def test_other_abi(self):
        graph = build_graph([node("app", "other", needed=["a.so"])])
        self.assertEqual(graph["edges"][0]["status"], "unsupported_abi")

    def test_unique_is_not_runtime_proof(self):
        graph = build_graph([node("app", needed=["a.so"]), node("lib/a", soname="a.so")])
        self.assertTrue(graph["all_unique_candidates"])
        self.assertFalse(graph["linker_resolution_verified"])
