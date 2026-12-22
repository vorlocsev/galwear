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
    excluded = []
    for project, scope in (("frameworks/native", "libs/binder"), ("frameworks/base", "core/jni")):
        tree = workspace / project
        sha = subprocess.check_output(["git", "-C", str(tree), "rev-parse", "HEAD"], text=True).strip()
        if sha != lock["platform/" + project]:
            raise ValueError(f"unexpected revision: {project}")
        revisions[project] = sha
        def git(*args):
            return subprocess.check_output(["git", "-C", str(tree), *args], timeout=30)
        entries = git("ls-tree", "-r", "-z", sha, "--", scope).decode().split("\0")
        for entry in entries:
            if not entry:
                continue
            meta, relative = entry.split("\t", 1)
            mode, kind, oid = meta.split()
            if Path(relative).suffix not in (".cpp", ".cc", ".c", ".h"):
                continue
            label = project + "/" + relative
            if mode == "120000":
                excluded.append(dict(path=label, reason="git_symlink_not_followed", blob=oid))
                continue
            if kind != "blob" or mode not in ("100644", "100755"):
                raise ValueError(f"unexpected source mode: {label}: {mode}")
            size = int(git("cat-file", "-s", oid))
            if size > 4*1024*1024:
                excluded.append(dict(path=label, reason="size_limit", size=size, blob=oid))
                continue
            data = git("cat-file", "blob", oid)
            if len(data) != size:
                raise ValueError(f"blob size mismatch: {label}")
            lines = data.decode("utf-8").splitlines()
            for name in FEATURES:
                for i, line in enumerate(lines):
                    if re.search(r"\b" + name + r"\b", line):
                        label = project + "/" + relative
                        files[label] = hashlib.sha256(data).hexdigest()
                        rows[name].append(dict(path=label, line=i+1,
                            context=[dict(line=j+1, text=lines[j]) for j in range(max(0,i-5), min(len(lines),i+6))]))
    return dict(schema=1, revisions=revisions, source_sha256=files, occurrences=rows, excluded_sources=excluded,
                fallback_semantics_verified=False, backport_required_verified=False,
                runtime_compatibility_verified=False, safe_to_flash=False)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("workspace", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.workspace.resolve(strict=True)), indent=2))
