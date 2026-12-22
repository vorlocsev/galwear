#!/usr/bin/env python3
"""Stage two historical GPL files and minimal Kbuild integration; compile-only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

DRIVER = "drivers/input/misc/tizen_detent.c"
HEADER = "include/linux/input/tizen_detent.h"
KCONFIG = "drivers/input/misc/Kconfig"
MAKEFILE = "drivers/input/misc/Makefile"
SYMBOL = "INPUT_TIZEN_DETENT"

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True, timeout=60)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--patch", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    if git(root, "rev-parse", "HEAD").strip() != "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793":
        raise ValueError("Unexpected QPR2 source revision")
    if git(root, "diff", "--name-only", "HEAD").strip():
        raise ValueError("Tracked QPR2 source already changed")
    for path in (DRIVER, HEADER):
        if (root/path).exists() or (root/path).is_symlink():
            raise ValueError("Source already exists: " + path)
    for path in (KCONFIG, MAKEFILE):
        if SYMBOL in (root/path).read_text():
            raise ValueError("Driver already registered")
    patch = a.patch.resolve(strict=True)
    includes = ["--include=" + path for path in (DRIVER, HEADER)]
    git(root, "apply", "--check", *includes, str(patch))
    git(root, "apply", *includes, str(patch))
    # Place independent entry after the existing menu; dependency retains its scope.
    with (root/KCONFIG).open("a") as f:
        f.write("\nconfig INPUT_TIZEN_DETENT\n"
                "\ttristate \"Samsung R800 rotary bezel (experimental)\"\n"
                "\tdepends on INPUT_MISC && GPIOLIB && OF\n"
                "\t help\n"
                "\t  Historical R800 driver; compile-only migration candidate.\n")
    with (root/MAKEFILE).open("a") as f:
        f.write("\nobj-$(CONFIG_INPUT_TIZEN_DETENT) += tizen_detent.o\n")
    paths = (DRIVER, HEADER, KCONFIG, MAKEFILE)
    result = dict(schema=1, revision=git(root, "rev-parse", "HEAD").strip(),
                  files={path: hashlib.sha256((root/path).read_bytes()).hexdigest() for path in paths},
                  historical_patch_sha256=hashlib.sha256(patch.read_bytes()).hexdigest(),
                  historical_driver_logic_unchanged=True, compile_verified=False,
                  runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(result, indent=2)+"\n")

if __name__ == "__main__":
    main()
