#!/usr/bin/env python3
"""Stage the UNBUILT GalWear host smoke candidate in a disposable AOSP checkout.

Default: read-only preflight. --apply: add one host-only Soong target and
copy the pinned test source. Never build, execute, flash, or modify images.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

TAG = "android-15.0.0_r22"
INIT_TREE = "966088c6e10aa68c05f9b1b55e1c1b27f8b650b0"
BP_BLOB = "ed19b4b865d0a61fabafe5257c155d5ed5744c1e"
TEST_BLOB = "c939bb876698dceacaf6b85763f20c4b23f4ec9e"
TEST = "init_parser_smoke_candidate.cpp"
MODULE = "galwear_init_parser_smoke"
STANZA = b'''
// GalWear synthetic parser-only smoke; NON-RELEASE.
cc_test_host {
    name: "galwear_init_parser_smoke",
    defaults: ["init_host_defaults"],
    srcs: ["init_parser_smoke_candidate.cpp"],
    static_libs: ["libinit_host"],
    visibility: ["//visibility:private"],
}
'''


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", str(root), *args], stderr=subprocess.PIPE
    ).decode("utf-8").strip()


def blob(data):
    return hashlib.sha1(
        b"blob " + str(len(data)).encode("ascii") + b"\0" + data
    ).hexdigest()


def prepare(root, apply):
    core = root / "system" / "core"
    init = core / "init"
    bp = init / "Android.bp"
    dest = init / TEST
    src = Path(__file__).resolve().with_name(TEST)
    for p in (root / "system", core, init, bp, src):
        require(not p.is_symlink(), f"Symlink refused: {p}")
    require(bp.is_file() and src.is_file(), "Missing required source")
    require(Path(git(core, "rev-parse", "--show-toplevel")).resolve() == core,
            "Expected independent system/core git checkout")
    head = git(core, "rev-parse", "HEAD")
    require(head == git(core, "rev-parse", f"refs/tags/{TAG}^{{commit}}"),
            "HEAD must equal exact locally available release tag")
    require(git(core, "rev-parse", "HEAD:init") == INIT_TREE,
            "Unexpected pinned init tree")
    require(not git(core, "status", "--porcelain", "--untracked-files=all"),
            "system/core checkout must be clean")
    require(not dest.exists() and not dest.is_symlink(), "Test destination exists")
    original, source = bp.read_bytes(), src.read_bytes()
    require(blob(original) == BP_BLOB, "Android.bp blob mismatch")
    require(blob(source) == TEST_BLOB, "Candidate blob mismatch")
    require(MODULE.encode() not in original, "Module already present")
    updated = original.rstrip(b"\n") + b"\n" + STANZA
    if apply:
        # Only use a disposable checkout, with no concurrent writer.
        # Exclusive destination creation avoids replacing existing files.
        with dest.open("xb") as stream:
            stream.write(source)
        try:
            require(bp.read_bytes() == original, "Concurrent Android.bp change")
            bp.write_bytes(updated)
        except Exception:
            # Do not silently overwrite an externally changed file.
            dest.unlink()
            raise
    return {
        "status": "STAGED_UNBUILT" if apply else "PREFLIGHT_ONLY",
        "system_core_commit": head,
        "init_tree": INIT_TREE,
        "original_bp_blob": BP_BLOB,
        "candidate_blob": TEST_BLOB,
        "planned_bp_sha256": hashlib.sha256(updated).hexdigest(),
        "candidate_sha256": hashlib.sha256(source).hexdigest(),
        "module": MODULE,
        "build_executed": False,
        "tests_executed": False,
        "factory_parse_verified": False,
        "safe_to_flash": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aosp-root", required=True, type=Path)
    parser.add_argument("--apply", action="store_true",
                        help="stage files only in a disposable clean checkout")
    args = parser.parse_args()
    try:
        result = prepare(args.aosp_root.resolve(strict=True), args.apply)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "BLOCKED", "error": str(exc),
                          "safe_to_flash": False}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
