#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
url=https://android.googlesource.com/platform/manifest
tag=android-15.0.0_r1
refs="$(timeout 90 git ls-remote --exit-code "$url" "refs/tags/$tag" "refs/tags/$tag^{}")"
sha="$(printf '%s\n' "$refs" | awk -v ref="refs/tags/$tag" '$2 == ref {print $1}')"
peeled="$(printf '%s\n' "$refs" | awk -v ref="refs/tags/$tag^{}" '$2 == ref {print $1}')"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]]
if [[ -n "$peeled" ]]; then
    [[ "$peeled" =~ ^[0-9a-f]{40}$ ]]
fi
printf 'manifest_url=%s\ntag=%s\ntag_object=%s\nresolved_ref=%s\n' "$url" "$tag" "$sha" "${peeled:-$sha}"
printf 'project_manifest_locked=false\nsource_sync_performed=false\nbuild_performed=false\n'
