"""Generate review-only Blueprint candidates from explicitly selected libraries."""
import json
import re
from dependency_graph import build_graph

def generate(records):
    records = list(records)
    graph = build_graph(records)
    if not records or not graph["all_unique_candidates"]:
        raise ValueError("Nonempty unambiguous dependency graph required")
    modules = {}
    for r in records:
        path = r["path"]
        if not re.fullmatch(r"(?:system|vendor)/lib(?:64)?/[A-Za-z0-9_.+-]+\.so", path):
            raise ValueError("Unsupported library path")
        abi = r["abi"]
        if abi not in ("arm32", "arm64") or path.split("/")[1] != ("lib64" if abi == "arm64" else "lib"):
            raise ValueError("ABI/path mismatch")
        if r.get("type") != "shared_or_pie" or r.get("interpreter") or r.get("soname") != path.split("/")[-1]:
            raise ValueError("Expected named shared library")
        name = "galwear_" + re.sub(r"[^A-Za-z0-9_]", "_", path)
        if name in modules.values():
            raise ValueError("Module name collision")
        modules[path] = name
    lines = ["// Review-only candidates. Not validated by Soong.", ""]
    for r in sorted(records, key=lambda x: x["path"]):
        path = r["path"]
        deps = sorted({modules[e["candidates"][0]] for e in graph["edges"] if e["source"] == path})
        lines.extend(["cc_prebuilt_library_shared {",
                      "    name: " + json.dumps(modules[path]) + ",",
                      "    enabled: false,",
                      "    srcs: [" + json.dumps(path) + "],",
                      "    compile_multilib: " + json.dumps("64" if r["abi"] == "arm64" else "32") + ",",
                      "    vendor: " + ("true" if path.startswith("vendor/") else "false") + ",",
                      "    shared_libs: " + json.dumps(deps) + ",",
                      "    strip: { none: true },",
                      "}", ""])
    return "\n".join(lines)
