#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="$(realpath "${1:?existing AOSP workspace required}")"
bash "$root/build/aosp15-soong-preflight.sh" "$workspace"
python3 - "$root" "$workspace" <<'PY'
import pathlib, sys, shutil, tempfile, os
root, workspace = map(pathlib.Path, sys.argv[1:])
parent = workspace / "external"
if not parent.is_dir() or parent.is_symlink():
    raise SystemExit("invalid external directory")
dest = parent / "galwear_abi_probe"
if dest.exists() or dest.is_symlink():
    raise SystemExit("destination already exists")
with tempfile.TemporaryDirectory(dir=parent, prefix=".galwear-stage-") as tmp:
    stage = pathlib.Path(tmp) / "probe"
    stage.mkdir()
    for name in ("Android.bp", "binder_echo.cpp"):
        shutil.copyfile(root / "src/abi_probe" / name, stage / name)
    # Reserve destination atomically; never replace existing content.
    dest.mkdir()
    try:
        for name in ("Android.bp", "binder_echo.cpp"):
            os.link(stage / name, dest / name)
    except BaseException:
        for name in ("Android.bp", "binder_echo.cpp"):
            (dest / name).unlink(missing_ok=True)
        dest.rmdir()
        raise
print("module_staged=true")
print("soong_build_verified=false")
PY
