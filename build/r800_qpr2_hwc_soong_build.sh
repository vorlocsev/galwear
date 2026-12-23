#!/usr/bin/env bash
# Full AOSP workspace required. Compile one non-installable module only.
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 <synced-aosp> <reference-lunch-target> <new-output-dir>" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
workspace=$(realpath "$1")
target=$2
output=$(realpath -m "$3")
[[ "$target" =~ ^[a-zA-Z0-9_]+-[a-zA-Z0-9_-]+-(user|userdebug|eng)$ ]]
[[ "$workspace" != / && "$workspace" != "$root" && "$workspace" != "$root/"* ]]
[[ "$output" != / && "$output" != "$root" && "$output" != "$root/"* && "$output" != "$workspace" && "$output" != "$workspace/"* && ! -e "$output" ]]
test -f "$workspace/.repo/galwear-manifest.lock.xml"
test ! -e "$workspace/.repo/local_manifests"
bash "$root/build/aosp15-soong-preflight.sh" "$workspace"
mkdir "$output"
# Confirm the current resolved manifest still agrees with the sync-time lock.
(cd "$workspace" && repo manifest -r -o "$output/current-manifest.xml")
python3 - "$workspace/.repo/galwear-manifest.lock.xml" "$output/current-manifest.xml" <<'PY'
import re, sys, xml.etree.ElementTree as ET
def revisions(path):
    rows = {}
    for p in ET.parse(path).getroot().findall(".//project"):
        key = (p.get("name"), p.get("path", p.get("name")))
        sha = p.get("revision", "")
        if key in rows or not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise ValueError("Invalid resolved project entry")
        rows[key] = sha
    if not rows:
        raise ValueError("Empty manifest")
    return rows
if revisions(sys.argv[1]) != revisions(sys.argv[2]):
    raise SystemExit("Resolved manifest differs from sync-time lock")
PY
python3 "$root/build/r800_qpr2_hwc_soong_stage.py" "$workspace" | tee "$output/staging.log"
export OUT_DIR="$output/out"
unset ALLOW_MISSING_DEPENDENCIES SOONG_ALLOW_MISSING_DEPENDENCIES
cd "$workspace"
# envsetup and lunch are platform-defined shell functions.
set +u
source build/envsetup.sh
lunch "$target"
set -u
primary=$(get_build_var TARGET_ARCH)
secondary=$(get_build_var TARGET_2ND_ARCH)
[[ "$primary" == arm || ( "$primary" == arm64 && "$secondary" == arm ) ]] ||
    { echo "Reference product must support ARM32" >&2; exit 1; }
jobs=$(getconf _NPROCESSORS_ONLN)
[[ "$jobs" =~ ^[0-9]+$ ]]
(( jobs > 8 )) && jobs=8
build/soong/soong_ui.bash --make-mode -j"$jobs" galwear_r800_hwc_compile_probe 2>&1 | tee "$output/soong-build.log"
python3 "$root/build/r800_qpr2_hwc_soong_verify.py" "$OUT_DIR" "$output/current-manifest.xml" "$target" | tee "$output/hwc-soong-report.json"
