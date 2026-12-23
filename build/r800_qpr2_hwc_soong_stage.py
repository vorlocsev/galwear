#!/usr/bin/env python3
"""Stage source-only HWC compilation module, never activate product packaging."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = "galwear_r800_hwc_compile_probe"
DESTINATION = Path("vendor/galwear/r800-hwc-probe")

def source_files(source):
    files = [source / name for name in
             ("Android.bp", "hwcomposer_r800.c", "r800_decon_abi.h")]
    headers = source / "include"
    if headers.is_symlink() or not headers.is_dir():
        raise ValueError("Invalid include root")
    for path in sorted(headers.rglob("*")):
        if path.is_symlink():
            raise ValueError("Symlink in HWC include tree")
        if path.is_file():
            if path.suffix != ".h":
                raise ValueError("Unexpected include file: " + str(path))
            files.append(path)
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Missing or invalid HWC source: " + str(path))
    if len(files) <= 3:
        raise ValueError("No HAL headers")
    bp = files[0].read_text()
    if ('name: "' + MODULE + '"' not in bp or
            'installable: false,' not in bp or 'compile_multilib: "32",' not in bp):
        raise ValueError("Unexpected Soong module contract")
    # Ignore comments when checking activation-related properties.
    body = "\n".join(line.split("//", 1)[0] for line in bp.splitlines())
    if any(key in body for key in ("init_rc:", "vintf_fragments:", "required:")):
        raise ValueError("Activation-related property found")
    return files

def stage(source, workspace):
    if not workspace.is_dir() or workspace.is_symlink():
        raise ValueError("Invalid workspace")
    dest = workspace / DESTINATION
    if dest.exists() or dest.is_symlink():
        raise ValueError("Refusing to overwrite staged module")
    for parent in (workspace / "vendor", workspace / "vendor/galwear"):
        if parent.is_symlink():
            raise ValueError("Symlink in destination")
    files = source_files(source)
    dest.parent.mkdir(parents=True, exist_ok=True)
    metadata = {}
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        staging = Path(temp)/"module"
        staging.mkdir()
        for path in files:
            relative = path.relative_to(source)
            target = staging/relative
            target.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes()
            target.write_bytes(data)
            metadata[relative.as_posix()] = hashlib.sha256(data).hexdigest()
        # Do not replace an existing module, even if it appeared during copying.
        dest.mkdir()
        try:
            for path in staging.iterdir():
                shutil.move(str(path), str(dest/path.name))
        except BaseException:
            shutil.rmtree(dest)
            raise
    return dict(schema=1, module=MODULE, destination=DESTINATION.as_posix(),
                source_sha256=metadata, installable=False,
                product_packages_modified=False, vintf_installed=False,
                soong_build_verified=False, service_registered=False, safe_to_flash=False)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    args = parser.parse_args()
    workspace = args.workspace.resolve(strict=True)
    if workspace == ROOT or workspace == Path("/") or ROOT in workspace.parents:
        parser.error("Use a separate AOSP workspace")
    subprocess.run(["bash", str(ROOT/"build/aosp15-soong-preflight.sh"),
                    str(workspace)], check=True)
    print(json.dumps(stage(ROOT/"src/hal", workspace), indent=2))

if __name__ == "__main__":
    main()
