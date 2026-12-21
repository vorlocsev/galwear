#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="$(realpath "${1:?existing AOSP workspace required}")"
[[ "$workspace" != "$root" && "$workspace" != / ]]
test -d "$workspace/.repo"
test -f "$workspace/build/envsetup.sh"
test -f "$workspace/build/soong/soong_ui.bash"
python3 - "$root/build/aosp15-priority-lock.json" "$workspace" <<'PY'
import json, pathlib, subprocess, sys
lock=json.load(open(sys.argv[1]))
root=pathlib.Path(sys.argv[2])
for name, sha in lock["projects"].items():
    path="build/make" if name=="platform/build" else name.removeprefix("platform/")
    actual=subprocess.check_output(["git","-C",str(root/path),"rev-parse","HEAD"],text=True).strip()
    if actual!=sha:
        raise SystemExit(f"{path}: expected {sha}, got {actual}")
print("priority_revision_check=PASS")
PY
df -h "$workspace"
printf 'workspace_preflight=PASS\nfull_manifest_verified=false\nsoong_build_verified=false\n'
