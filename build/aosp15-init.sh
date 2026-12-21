#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="$(realpath "${1:?existing empty workspace required}")"
[[ "$workspace" != / && "$workspace" != "$root" && "$workspace" != "$root/"* ]]
test -d "$workspace"
[[ -z "$(find "$workspace" -mindepth 1 -maxdepth 1 -print -quit)" ]]
command -v repo >/dev/null
command -v git >/dev/null
sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_commit"])' "$root/build/aosp15-reference.json")"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]]
cd "$root"
bash build/aosp15-manifest-preflight.sh
cd "$workspace"
timeout 600 repo init -u https://android.googlesource.com/platform/manifest -b android-15.0.0_r1 --no-clone-bundle
actual="$(git -C .repo/manifests rev-parse HEAD)"
[[ "$actual" == "$sha" ]] || { echo "Manifest revision mismatch" >&2; exit 1; }
printf 'repo_init_verified=true\nmanifest_commit=%s\nsource_sync_performed=false\n' "$actual"
