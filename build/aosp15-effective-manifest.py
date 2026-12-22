#!/usr/bin/env python3
"""Check selected project identities in the flattened Repo manifest."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]

def inspect(xml, lock):
    root = ET.fromstring(xml)
    if root.tag != "manifest" or root.findall(".//include"):
        raise ValueError("expected flattened manifest")
    default = root.find("default")
    defaults = default.attrib if default is not None else {}
    remotes = {r.attrib["name"]: r.attrib for r in root.findall("remote")}
    projects = root.findall("project")
    if len({p.get("path", p.get("name")) for p in projects}) != len(projects):
        raise ValueError("duplicate project checkout path")
    results = []
    for name, sha in sorted(lock["projects"].items()):
        matches = [p for p in projects if p.get("name") == name]
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous project: {name}")
        p = matches[0]
        path = p.get("path", name)
        expected = "build/make" if name == "platform/build" else name.removeprefix("platform/")
        if path != expected:
            raise ValueError(f"unexpected checkout path: {name}: {path}")
        remote = remotes[p.get("remote", defaults.get("remote"))]
        revision = p.get("revision") or remote.get("revision") or defaults.get("revision")
        tag = lock["tag"]
        if revision not in (sha, tag, "refs/tags/" + tag):
            raise ValueError(f"unexpected revision: {name}: {revision}")
        if not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise ValueError(f"invalid pinned SHA: {name}")
        results.append(dict(name=name, path=path, revision=revision, pinned_sha=sha,
                            remote=remote["name"], fetch=remote.get("fetch"),
                            revision_is_pinned_sha=revision == sha))
    return dict(project_count=len(projects), manifest_sha256=hashlib.sha256(xml).hexdigest(),
                priority_projects=results, priority_manifest_entries_match=True,
                checkout_verified=False, full_manifest_locked=False)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    lock = json.loads((ROOT / "build/aosp15-priority-lock.json").read_text())
    print(json.dumps(inspect(args.manifest.read_bytes(), lock), indent=2))

if __name__ == "__main__":
    main()
