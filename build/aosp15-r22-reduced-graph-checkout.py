#!/usr/bin/env python3
"""Reduced AOSP r22 reference graph experiment; not the r1 build workspace."""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import urllib.request
import urllib.error
import time
import xml.etree.ElementTree as ET

BASE = "https://android.googlesource.com/"
MIRROR = "https://github.com/msft-mirror-aosp/platform.prebuilts.tools.git"
LOCK = Path(__file__).with_name("aosp15-r22-reduced-graph-lock.json")
KMS = Path(__file__).with_name("aosp15-kms-owners-lock.json")

def git(dest, *args, timeout=600):
    return subprocess.check_output(["git", "-C", str(dest), "-c",
        "http.followRedirects=false", "-c", "http.version=HTTP/1.1",
        *args], text=True, timeout=timeout).strip()

def relative(path):
    if not path or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts:
        raise ValueError("Unsafe relative path: " + repr(path))
    return Path(path)

def space(root, minimum=3):
    if shutil.disk_usage(root).free < minimum*1024**3:
        raise RuntimeError("Insufficient scratch disk")

def main(root):
    root.mkdir()
    lock = json.loads(LOCK.read_text())
    kms = json.loads(KMS.read_text())
    tag = "refs/tags/" + lock["tag"]
    assert tag == "refs/tags/android-15.0.0_r22"
    assert kms["references"][lock["tag"]]["manifest_revision"] == lock["manifest_commit"]
    url = BASE+"platform/manifest/+/"+lock["manifest_commit"]+"/default.xml?format=TEXT"
    for attempt in range(5):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                raw = base64.b64decode(response.read(), validate=True)
            break
        except (urllib.error.URLError, TimeoutError) as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code not in (408, 429, 500, 502, 503, 504):
                raise
            if attempt == 4:
                raise
            delay = 2 ** (attempt + 1)
            print(f"Manifest request failed: {exc}; retry in {delay}s", flush=True)
            time.sleep(delay)
    blob = hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    assert blob == lock["manifest_default_xml_git_blob"]
    manifest = ET.fromstring(raw)
    assert manifest.find("default").get("revision") == tag
    projects = {p.get("path",p.get("name")):p for p in manifest.findall("project")}
    entries = lock["projects"]
    assert len(entries)==321 and len({e["path"] for e in entries})==321
    rows = []
    for entry in entries:
        path, expected = entry["path"], entry["commit"]
        assert re.fullmatch(r"[a-f0-9]{40}",expected)
        space(root)
        project = projects[path]
        assert not any(key in project.attrib for key in ("remote","revision","upstream"))
        dest = root/relative(path)
        dest.mkdir(parents=True,exist_ok=True)
        git(dest,"init","-q")
        upstream = BASE+project.get("name")
        sparse = entry.get("sparse_paths")
        if sparse:
            assert path=="prebuilts/tools"
            space(root,8)
            refs = dict((name,sha) for sha,name in
                        (line.split("\t",1) for line in git(dest,"ls-remote",upstream,tag,tag+"^{}",timeout=90).splitlines()))
            assert refs.get(tag+"^{}",refs.get(tag))==expected
            git(dest,"remote","add","origin",MIRROR)
            git(dest,"config","remote.origin.promisor","true")
            git(dest,"config","remote.origin.partialclonefilter","blob:none")
            trace = subprocess.run(["git","-C",str(dest),"-c","protocol.version=2",
                "ls-remote","origin",tag],env={**os.environ,"GIT_TRACE_PACKET":"1"},
                text=True,capture_output=True,check=True,timeout=90)
            if not any("fetch=" in line and " filter" in line for line in trace.stderr.splitlines()):
                raise RuntimeError("Mirror does not advertise filtering")
            fetch = subprocess.run(["git","-C",str(dest),"-c","protocol.version=2",
                "fetch","--depth=1","--filter=blob:none","--no-tags","origin",tag],
                text=True,capture_output=True,check=True,timeout=600)
            if "filtering not recognized" in fetch.stderr.lower() or not list((dest/".git/objects/pack").glob("*.promisor")):
                raise RuntimeError("Partial clone not confirmed")
            git(dest,"sparse-checkout","set","--cone",*[str(relative(p)) for p in sparse])
        else:
            for attempt in range(3):
                try:
                    print(f"Fetching {path}: attempt {attempt+1}/3", flush=True)
                    git(dest,"fetch","--depth=1","--no-tags",upstream,tag)
                    break
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                    if attempt == 2:
                        raise
                    delay = 5 * (2 ** attempt)
                    print(f"Fetch failed for {path}: {exc}; retry in {delay}s", flush=True)
                    time.sleep(delay)
        actual = git(dest,"rev-parse","FETCH_HEAD^{commit}")
        if actual!=expected:
            raise RuntimeError("Revision mismatch: "+path)
        git(dest,"checkout","--detach",actual)
        if git(dest,"status","--porcelain","--untracked-files=no"):
            raise RuntimeError("Modified checkout: "+path)
        for spec in entry.get("definitions", []):
            bp=relative(spec["path"])
            if git(dest,"hash-object",str(bp))!=spec["git_blob"]:
                raise RuntimeError("Module definition blob mismatch: "+spec["module"])
            if spec["module"] not in re.findall(r'\bname\s*:\s*"([^"]+)"',(dest/bp).read_text()):
                raise RuntimeError("Module definition missing: "+spec["module"])
        for name,spec in kms["modules"].items():
            if spec["project"]==path:
                assert expected==kms["references"][lock["tag"]]["projects"][path]
                data=(dest/relative(spec["path"])).read_bytes()
                assert hashlib.sha256(data).hexdigest()==spec["sha256"]
                assert name in re.findall(r'\bname\s*:\s*"([^"]+)"',data.decode())
        space(root)
        row=dict(path=path,commit=actual,sparse=bool(sparse),free_disk_bytes=shutil.disk_usage(root).free)
        rows.append(row)
        print(json.dumps(row),flush=True)
    for entry in entries:
        path=entry["path"]
        for link in projects[path].findall("linkfile"):
            src=root/relative(path)/relative(link.get("src"))
            dst=root/relative(link.get("dest"))
            if not src.exists() or dst.exists() or dst.is_symlink():
                raise RuntimeError("Invalid manifest linkfile: "+str(dst))
            dst.parent.mkdir(parents=True,exist_ok=True)
            dst.symlink_to(src)
    return dict(schema=1,tag=lock["tag"],manifest_commit=lock["manifest_commit"],
                projects=rows,full_manifest_synced=False,graph_verified=False,
                safe_to_flash=False)

if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("usage: checkout.py <new-root> <report-json>")
    report=main(Path(sys.argv[1]).resolve())
    Path(sys.argv[2]).write_text(json.dumps(report,indent=2)+"\n")
