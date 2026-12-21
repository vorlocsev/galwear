#!/usr/bin/env python3
"""Resolve selected AOSP project tags; not a complete manifest lock."""
import argparse
import json
import re
import subprocess

def resolve(project, tag):
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*", project) or any(p in (".", "..") for p in project.split("/")):
        raise ValueError("invalid project")
    if not re.fullmatch(r"android-15\.0\.0_r[0-9]+", tag):
        raise ValueError("invalid tag")
    url = "https://android.googlesource.com/" + project
    ref = "refs/tags/" + tag
    result = subprocess.run(["git", "ls-remote", "--exit-code", url, ref, ref+"^{}"],
                            check=False, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"{project}: git ls-remote exit {result.returncode}: {result.stderr.strip()[:2000]}")
    refs = {}
    for line in result.stdout.splitlines():
        sha, key = line.split()
        if key not in (ref, ref+"^{}") or key in refs or not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValueError("unexpected ref response")
        refs[key] = sha
    if ref not in refs:
        raise ValueError("missing tag")
    return dict(project=project, url=url, tag=tag, tag_object=refs[ref],
                resolved_ref=refs.get(ref+"^{}", refs[ref]))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("projects", nargs="+")
    parser.add_argument("--tag", default="android-15.0.0_r1")
    args = parser.parse_args()
    if len(args.projects) > 10 or len(set(args.projects)) != len(args.projects):
        parser.error("select 1-10 unique projects")
    print(json.dumps(dict(projects=[resolve(p,args.tag) for p in sorted(args.projects)],
                          project_manifest_locked=False, source_sync_performed=False), indent=2))
if __name__ == "__main__":
    main()
