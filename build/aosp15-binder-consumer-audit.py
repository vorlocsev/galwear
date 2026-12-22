#!/usr/bin/env python3
"""Read-only identifier and call-site inventory of pinned Android userspace."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FEATURES = (
    "BINDER_ENABLE_ONEWAY_SPAM_DETECTION", "BR_ONEWAY_SPAM_SUSPECT",
    "BINDER_FREEZE", "BINDER_GET_FROZEN_INFO", "BR_FROZEN_REPLY",
)

def audit(workspace):
    lock = json.loads((ROOT / "build/aosp15-priority-lock.json").read_text())["projects"]
    rows = {name: [] for name in FEATURES}
    revisions = {}
    files = {}
    for project, scope in (("frameworks/native", "libs/binder"), ("frameworks/base", "core/jni")):
        tree = workspace / project
        sha = subprocess.check_output(["git", "-C", str(tree), "rev-parse", "HEAD"], text=True).strip()
        if sha != lock["platform/" + project]:
            raise ValueError(f"unexpected revision: {project}")
        revisions[project] = sha
        paths = subprocess.check_output(["git", "-C", str(tree), "ls-files", "-z", "--", scope]).decode().split("\0")
        for relative in paths:
            if not relative or Path(relative).suffix not in (".cpp", ".cc", ".c", ".h"):
                continue
            path = tree / relative
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 4*1024*1024:
                raise ValueError(f"unexpected source: {path}")
            data = path.read_bytes()
            lines = data.decode("utf-8").splitlines()
            for name in FEATURES:
                for i, line in enumerate(lines):
                    if re.search(r"\b" + name + r"\b", line):
                        label = project + "/" + relative
                        files[label] = hashlib.sha256(data).hexdigest()
                        rows[name].append(dict(path=label, line=i+1,
                            context=[dict(line=j+1, text=lines[j]) for j in range(max(0,i-5), min(len(lines),i+6))]))
    return dict(schema=1, revisions=revisions, source_sha256=files, occurrences=rows,
                fallback_semantics_verified=False, backport_required_verified=False,
                runtime_compatibility_verified=False, safe_to_flash=False)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("workspace", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.workspace.resolve(strict=True)), indent=2))
