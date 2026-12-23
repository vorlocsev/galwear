#!/usr/bin/env python3
"""Read-only exact module-name discovery; no dependency substitution."""
import json
import re
import subprocess
import sys
from pathlib import Path

NAMES = {"google-api-common", "proto-google-common-protos"}
PROJECTS = ("external/googleapis", "external/google-cloud-java",
            "external/google-auth-library-java", "external/grpc-grpc-java",
            "prebuilts/tools", "tools/tradefederation/core",
            "tools/tradefederation/prebuilts", "prebuilts/misc")
TAG = "refs/tags/android-15.0.0_r22"

def git(root, *args):
    return subprocess.check_output(["git","-C",str(root),*args],timeout=600)

def main(root):
    root.mkdir()
    results = []
    for i, project in enumerate(PROJECTS):
        dest = root/str(i)
        dest.mkdir()
        git(dest,"init","-q")
        git(dest,"remote","add","origin","https://android.googlesource.com/platform/"+project)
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
    if len(sys.argv)!=3:
        raise SystemExit("usage: scan.py <new-scratch> <report>")
    Path(sys.argv[2]).write_text(json.dumps(main(Path(sys.argv[1])),indent=2)+"\n")
