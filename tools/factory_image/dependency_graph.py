"""Conservative SONAME candidate matching, not Android linker resolution."""
from collections import defaultdict

def build_graph(records):
    nodes = {}
    index = defaultdict(list)
    for record in records:
        path = record["path"]
        if not isinstance(path, str) or not path or path in nodes:
            raise ValueError("Invalid or duplicate component path")
        nodes[path] = record
        abi = record["abi"]
        name = record.get("soname")
        if abi in ("arm32", "arm64") and name and record.get("type") == "shared_or_pie":
            index[(abi, name)].append(path)
    edges = []
    for path, record in sorted(nodes.items()):
        abi = record["abi"]
        for name in sorted(set(record.get("needed", []))):
            candidates = sorted(index.get((abi, name), []))
            if abi not in ("arm32", "arm64"):
                status = "unsupported_abi"
            elif len(candidates) == 1:
                status = "unique_candidate"
            elif candidates:
                status = "ambiguous"
            elif any(key[1] == name for key in index):
                status = "abi_mismatch"
            else:
                status = "missing"
            edges.append({"source": path, "needed": name, "status": status,
                          "candidates": candidates})
    return {"nodes": sorted(nodes), "edges": edges,
            "all_unique_candidates": all(e["status"] == "unique_candidate" for e in edges),
            "linker_resolution_verified": False}
