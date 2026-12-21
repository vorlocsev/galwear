#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="$(realpath "${1:?initialized AOSP workspace required}")"
[[ "${2:-}" == --confirm-sync ]] || { echo "Explicit --confirm-sync required" >&2; exit 2; }
[[ "$workspace" != / && "$workspace" != "$root" && "$workspace" != "$root/"* ]]
jobs="${AOSP_SYNC_JOBS:-4}"
[[ "$jobs" =~ ^[1-8]$ ]]
command -v repo >/dev/null
test -d "$workspace/.repo/manifests"
sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_commit"])' "$root/build/aosp15-reference.json")"
[[ "$(git -C "$workspace/.repo/manifests" rev-parse HEAD)" == "$sha" ]]
available="$(df -Pk "$workspace" | awk 'END {print $4}')"
[[ "$available" =~ ^[0-9]+$ ]]
(( available >= 400 * 1024 * 1024 )) || { echo "Require 400 GiB free before initial sync" >&2; exit 1; }
cd "$workspace"
test ! -e .repo/local_manifests
test ! -e .repo/galwear-manifest.lock.xml
timeout 24h repo sync -c -j"$jobs" --fail-fast --no-manifest-update
bash "$root/build/aosp15-soong-preflight.sh" "$workspace"
tmp="$(mktemp "$workspace/.repo/galwear-lock.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
repo manifest -r -o "$tmp"
python3 - "$tmp" <<'PY'
import re, sys, xml.etree.ElementTree as ET
root=ET.parse(sys.argv[1]).getroot()
projects=root.findall(".//project")
if root.tag!="manifest" or not projects or root.findall(".//include"):
    raise SystemExit("invalid resolved manifest")
if any(not re.fullmatch(r"[0-9a-f]{40}", p.get("revision","")) for p in projects):
    raise SystemExit("unresolved project revision")
print("resolved_project_count="+str(len(projects)))
PY
ln "$tmp" .repo/galwear-manifest.lock.xml
sha256sum .repo/galwear-manifest.lock.xml
printf 'source_sync_performed=true\nresolved_manifest_exported=true\nsoong_build_verified=false\n'
