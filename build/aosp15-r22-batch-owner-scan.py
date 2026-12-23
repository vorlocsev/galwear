#!/usr/bin/env python3
"""Read-only exact module-name discovery; no dependency substitution."""
import json
import base64
import hashlib
import urllib.request
import xml.etree.ElementTree as ET
import re
import subprocess
import sys
from pathlib import Path

NAMES = set(json.loads(Path(__file__).with_name("aosp15-r22-missing-modules.json").read_text())["modules"])
PROJECTS = ("external/googleapis", "external/google-cloud-java",
            "external/google-auth-library-java", "external/grpc-grpc-java",
            "prebuilts/tools", "tools/tradefederation/core",
            "tools/tradefederation/prebuilts", "prebuilts/misc")
TAG = "refs/tags/android-15.0.0_r22"

def git(root, *args):
    return subprocess.check_output(["git","-C",str(root),*args],timeout=600)

def main(root):
    root.mkdir()
    lock = json.loads(Path(__file__).with_name('aosp15-r22-reduced-graph-lock.json').read_text())
    url = 'https://android.googlesource.com/platform/manifest/+/'+lock['manifest_commit']+'/default.xml?format=TEXT'
    with urllib.request.urlopen(url, timeout=60) as response:
        raw = base64.b64decode(response.read())
    if hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=lock['manifest_default_xml_git_blob']:
        raise ValueError('Manifest blob mismatch')
    manifest = ET.fromstring(raw)
    mapping = {p.get('path',p.get('name')):p.get('name') for p in manifest.findall('project')}
    prefixes = ("external/", "system/", "packages/modules/", "frameworks/", "art", "tools/", "prebuilts/")
    existing = {p["path"] for p in lock["projects"]}
    candidates = sorted(p for p in mapping if p not in existing and p.startswith(prefixes) and not p.startswith(("prebuilts/clang/", "prebuilts/gcc/", "prebuilts/sdk", "prebuilts/module_sdk/")))
    results = []
    for i, project in enumerate(candidates):
        if i % int(sys.argv[4]) != int(sys.argv[3]):
            continue
        dest = root/str(i)
        dest.mkdir()
        git(dest,"init","-q")
        git(dest,"remote","add","origin","https://android.googlesource.com/"+mapping[project])
        git(dest,"-c","protocol.version=2","fetch","--depth=1","--filter=blob:none","--no-tags","origin",TAG)
        revision = git(dest,"rev-parse","FETCH_HEAD^{commit}").decode().strip()
        paths = git(dest,"ls-tree","-r","--name-only",revision).decode().splitlines()
        paths = [p for p in paths if p.endswith("Android.bp")]
        if len(paths)>5000:
            raise ValueError("Too many Blueprint files")
        matches = []
        for path in paths:
            raw = git(dest,"show",revision+":"+path)
            for name in NAMES.intersection(re.findall(r'\bname\s*:\s*"([^"]+)"',raw.decode("utf-8"))):
                matches.append(dict(module=name,path=path,git_blob=git(dest,"rev-parse",revision+":"+path).decode().strip()))
        row = dict(project=project,revision=revision,scanned=len(paths),matches=matches)
        results.append(row)
        print(json.dumps(row),flush=True)
    return dict(projects=results,missing=sorted(NAMES-{m["module"] for r in results for m in r["matches"]}),graph_verified=False)

if __name__=="__main__":
    if len(sys.argv)!=5:
        raise SystemExit("usage: scan.py <new-scratch> <report>")
    report = main(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({'shard_missing':report['missing']}))
