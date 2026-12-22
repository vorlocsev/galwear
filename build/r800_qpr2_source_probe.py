#!/usr/bin/env python3
"""Read-only comparison of the historical R800 patch against official QPR2."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

def git(work, *args, timeout=120, check=True):
    return subprocess.run(["git", "-C", str(work), *args], text=True,
                          capture_output=True, timeout=timeout, check=check)


def patch_entries(text):
    """Distinguish intentional new files from absent prerequisites."""
    sections = re.split(r"(?m)(?=^diff --git )", text)
    entries = {}
    for section in sections:
        if not section.startswith("diff --git "):
            continue
        header = section.splitlines()[0]
        m = re.fullmatch(r"diff --git a/([A-Za-z0-9_./+-]+) b/([A-Za-z0-9_./+-]+)", header)
        if not m or m[1] != m[2] or ".." in m[1].split("/") or m[1].startswith("/"):
            raise ValueError("Unsupported patch header: " + header)
        path = m[1]
        if path in entries:
            raise ValueError("Repeated patch path: " + path)
        if re.search(r"(?m)^new file mode ", section):
            operation = "add"
        elif re.search(r"(?m)^deleted file mode ", section):
            operation = "delete"
        else:
            operation = "modify"
        entries[path] = operation
    return entries

def subsystem(path):
    if path.startswith(("drivers/video/", "drivers/gpu/")):
        return "display_gpu"
    if path.startswith(("drivers/input/", "include/linux/input/")):
        return "input"
    if path.startswith(("drivers/sensorhub/", "drivers/gps/", "include/linux/sensor/")):
        return "sensors_gnss"
    if path.startswith("sound/"):
        return "audio"
    if path.startswith("drivers/net/"):
        return "wifi"
    if path.startswith("drivers/mmc/"):
        return "storage_sdio"
    if path.startswith(("drivers/soc/", "drivers/power/", "drivers/regulator/",
                        "drivers/cpuidle/", "include/soc/")):
        return "soc_power_debug"
    return "other_review"

def classify(operation, present, check_exit):
    if operation == "add" and not present:
        return "new_file_candidate" if check_exit == 0 else "new_file_conflict"
    if operation != "add" and not present:
        return "missing_base_file"
    if operation == "add" and present:
        return "existing_file_collision"
    return "context_matches" if check_exit == 0 else "context_conflict"

def file_review(scratch, patch, entries, found):
    rows = []
    for path, operation in sorted(entries.items()):
        check = git(scratch, "apply", "--check", "--include=" + path,
                    str(patch), timeout=30, check=False)
        present = path in found
        rows.append(dict(path=path, subsystem=subsystem(path), operation=operation,
                         present=present, check_exit=check.returncode,
                         status=classify(operation, present, check.returncode),
                         stderr=check.stderr[-2000:]))
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repository", type=Path, required=True)
    p.add_argument("--scratch", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.repository.resolve(strict=True)
    scratch = a.scratch.resolve()
    if scratch.exists() or scratch == root or root in scratch.parents:
        p.error("Expected new scratch directory outside repository")
    pin = json.loads((root / "src/kernel/r800-qpr2-reference.json").read_text())
    url = pin["repository"]
    if url != "https://android.googlesource.com/kernel/exynos":
        p.error("Unexpected source repository")
    for key in ("commit", "tag_object"):
        if not re.fullmatch(r"[a-f0-9]{40}", pin[key]):
            p.error("Invalid pin")
    tag = "refs/tags/" + pin["tag"]
    branch = "refs/heads/" + pin["branch"]
    refs = dict(line.split("\t")[::-1] for line in git(root, "ls-remote", url,
                tag, tag + "^{}", branch).stdout.splitlines())
    if refs.get(tag) != pin["tag_object"] or refs.get(tag + "^{}") != pin["commit"]:
        raise SystemExit("Official tag does not match pin")
    if branch not in refs:
        raise SystemExit("Official QPR2 branch missing")
    patch = root / "src/kernel/r800-wearos.patch"
    data = patch.read_bytes()
    paths = sorted(set(re.findall(r"^diff --git a/([^ \n]+) b/[^ \n]+$",
                                 data.decode("utf-8"), re.M)))
    targets = sorted(set(re.findall(r"^diff --git a/[^ \n]+ b/([^ \n]+)$",
                                   data.decode("utf-8"), re.M)))
    paths = sorted(set(paths + targets))
    if len(paths) < 100 or any(not re.fullmatch(r"[A-Za-z0-9_./+-]+", x)
                              or ".." in x.split("/") or x.startswith("/") for x in paths):
        raise SystemExit("Unexpected patch paths")
    scratch.mkdir(parents=True)
    git(scratch, "init", "-q")
    git(scratch, "remote", "add", "origin", url)
    git(scratch, "-c", "protocol.version=2", "fetch", "--depth=1", "--filter=blob:none",
        "--no-tags", "origin", tag, timeout=1200)
    actual = git(scratch, "rev-parse", "FETCH_HEAD^{commit}").stdout.strip()
    if actual != pin["commit"]:
        raise SystemExit("Fetched commit mismatch")
    git(scratch, "sparse-checkout", "set", "--no-cone", *["/" + x for x in paths],
        timeout=120)
    git(scratch, "-c", "advice.detachedHead=false", "checkout", "--detach", actual, timeout=600)
    found = set(git(scratch, "ls-tree", "-r", "--name-only", actual, "--", *paths).stdout.splitlines())
    result = git(scratch, "apply", "--check", str(patch), timeout=120, check=False)
    entries = patch_entries(data.decode("utf-8"))
    if set(entries) != set(paths):
        raise SystemExit("Patch path inventory mismatch")
    rows = file_review(scratch, patch, entries, found)
    counts = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    tree_paths = git(scratch, "ls-tree", "-r", "--name-only", actual).stdout.splitlines()
    defconfigs = [p for p in tree_paths if p.startswith("arch/arm64/configs/")]
    build_configs = [p for p in tree_paths if re.search(r"(^|/)build\.config(?:\.|$)", p)]
    board_dts = [p for p in tree_paths if p.startswith("arch/arm64/boot/dts/")
                 and re.search(r"9110|r11|r800", p, re.I)]
    if git(scratch, "status", "--porcelain").stdout.strip():
        raise SystemExit("Scratch tree changed unexpectedly")
    report = {
        "schema": 1, "qpr2_commit": actual, "tag_object": refs[tag],
        "branch_head": refs[branch],
        "branch_head_equals_release": refs[branch] == actual,
        "branch_ancestry_verified": refs[branch] == actual,
        "patch_sha256": hashlib.sha256(data).hexdigest(),
        "paths_present": sorted(found), "paths_absent": sorted(set(paths) - found),
        "patch_check_exit": result.returncode, "patch_check_stderr": result.stderr[-40000:],
        "historical_patch_applies_cleanly": result.returncode == 0,
        "per_file_review": rows, "classification_counts": counts,
        "arm64_configs": defconfigs, "build_configs": build_configs,
        "candidate_board_dts": board_dts,
        "independent_checks_do_not_prove_combined_compatibility": True,
        "patch_applied": False, "build_verified": False, "hardware_tested": False,
        "safe_to_flash": False,
    }
    a.report.write_text(json.dumps(report, indent=2) + "\n")
    print("QPR2 commit:", actual)
    print("Patch paths present:", len(found), "absent:", len(paths) - len(found))
    print("Historical patch dry-run exit:", result.returncode)
    print("Per-file classification:", json.dumps(counts, sort_keys=True))
    for row in rows:
        print(row["status"], row["subsystem"], row["path"])
    print("Candidate build configs:", json.dumps(build_configs))
    print("Candidate ARM64 defconfigs:", json.dumps(defconfigs))
    print("Candidate board DTS:", json.dumps(board_dts))
    print(result.stderr[-12000:])

if __name__ == "__main__":
    main()
