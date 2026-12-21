#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?output directory required}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_commit"])' "$root/build/aosp15-reference.json")"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]]
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init -q
timeout 120 git -C "$tmp" fetch --depth=1 https://android.googlesource.com/platform/manifest "$sha"
[[ "$(git -C "$tmp" rev-parse FETCH_HEAD)" == "$sha" ]]
git -C "$tmp" show FETCH_HEAD:default.xml > "$out/default.xml"
python3 - "$out" "$sha" <<'PY'
import json, hashlib, pathlib, sys, xml.etree.ElementTree as ET
out = pathlib.Path(sys.argv[1])
raw = (out / "default.xml").read_bytes()
root = ET.fromstring(raw)
assert root.tag == "manifest"
projects = [dict(p.attrib) for p in root.findall("project")]
report = dict(manifest_commit=sys.argv[2], manifest_sha256=hashlib.sha256(raw).hexdigest(),
              direct_project_count=len(projects), projects=projects,
              includes=[dict(p.attrib) for p in root.findall("include")],
              defaults=[dict(p.attrib) for p in root.findall("default")],
              remotes=[dict(p.attrib) for p in root.findall("remote")],
              project_manifest_locked=False, source_sync_performed=False)
(out / "inventory.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
print("Direct projects:", len(projects))
PY
