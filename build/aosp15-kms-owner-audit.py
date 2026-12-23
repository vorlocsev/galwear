#!/usr/bin/env python3
"""Read only selected Android.bp blobs from official AOSP projects."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

OWNERS = {
    "external/google-cloud-java": {"google-cloud-kms"},
    "external/aws-sdk-java-v2": {"awssdk-kms", "awssdk-url-connection-client"},
}
TAGS = ("android-15.0.0_r1", "android-15.0.0_r22")
R1_MANIFEST = "2f91a1ccd8a14ab34358ef141bfb1fc68d200bb4"

def git(root, *args):
    return subprocess.check_output(["git","-C",str(root),*args],timeout=180)

def fetch(root, project, tag):
    dest = root/project
    dest.mkdir(parents=True)
    git(dest,"init","-q")
    git(dest,"remote","add","origin","https://android.googlesource.com/platform/"+project)
    git(dest,"-c","protocol.version=2","fetch","--depth=1","--filter=blob:none",
        "--no-tags","origin","refs/tags/"+tag)
    sha = git(dest,"rev-parse","FETCH_HEAD^{commit}").decode().strip()
    if not re.fullmatch(r"[a-f0-9]{40}",sha):
        raise ValueError("Invalid fetched revision")
    return dest,sha

def inspect(root, tag):
    manifest, manifest_sha = fetch(root,"manifest",tag)
    if tag == TAGS[0] and manifest_sha != R1_MANIFEST:
        raise ValueError("Android 15 r1 manifest pin mismatch")
    xml = ET.fromstring(git(manifest,"show",manifest_sha+":default.xml"))
    present = {p.get("name") for p in xml.findall(".//project")}
    results = {}
    for project, expected in OWNERS.items():
        if "platform/"+project not in present:
            results[project] = dict(manifest_project_present=False, modules={})
            continue
        tree,sha = fetch(root,project,tag)
        paths = git(tree,"ls-tree","-r","--name-only",sha).decode().splitlines()
        candidates = [p for p in paths if p.endswith("Android.bp") and
                      (p=="Android.bp" or "kms" in p.lower() or "url-connection-client" in p.lower())]
        if len(candidates)>100:
            raise ValueError("Unexpected candidate count")
        modules = {name:[] for name in sorted(expected)}
        for path in candidates:
            data = git(tree,"show",sha+":"+path)
            names = set(re.findall(r'\bname\s*:\s*"([^"]+)"',data.decode("utf-8")))
            for name in expected & names:
                modules[name].append(dict(path=path,sha256=hashlib.sha256(data).hexdigest()))
        results[project] = dict(manifest_project_present=True,revision=sha,modules=modules)
    return dict(tag=tag,manifest_revision=manifest_sha,projects=results)

def main():
    if len(sys.argv)!=2:
        raise SystemExit("usage: audit.py <new-scratch-dir>")
    root=Path(sys.argv[1])
    root.mkdir()
    records=[inspect(root/tag,tag) for tag in TAGS]
    lock=json.loads(Path(__file__).with_name("aosp15-kms-owners-lock.json").read_text())
    for record in records:
        expected=lock["references"][record["tag"]]
        if record["manifest_revision"]!=expected["manifest_revision"]:
            raise ValueError("Manifest revision differs from verified lock")
        for project, revision in expected["projects"].items():
            actual=record["projects"][project]
            if not actual["manifest_project_present"] or actual["revision"]!=revision:
                raise ValueError("Provider revision differs from verified lock: "+project)
        for name, spec in lock["modules"].items():
            actual=record["projects"][spec["project"]]["modules"][name]
            if actual != [dict(path=spec["path"],sha256=spec["sha256"])]:
                raise ValueError("Provider definition differs from verified lock: "+name)

    print(json.dumps(dict(schema=1,references=records,verified_owner_lock_matches=True,full_dependency_graph_verified=False,
                          mixed_revisions_used_for_build=False,soong_build_verified=False,
                          safe_to_flash=False),indent=2))

if __name__=="__main__":
    main()
