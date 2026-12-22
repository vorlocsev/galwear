#!/usr/bin/env python3
"""Stage historical touchscreen changes in disposable QPR2 tree, not for boot."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

DRIVER = "drivers/input/touchscreen/zxt_ztm620_ts.c"
MAKEFILE = "drivers/input/touchscreen/Makefile"
KCONFIG = "drivers/input/touchscreen/Kconfig"
PIN = "5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793"
UPGRADE = ("static bool ztm620_upgrade_firmware(struct ztm620_info *info, "
           "const u8 *firmware_data, u32 size)\n{\n")

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   text=True, timeout=60)

def inhibit_upgrade(source):
    if source.count(UPGRADE) != 1:
        raise ValueError("Unexpected firmware upgrade entry point")
    # Keep the original code type-checked, but make this entry point fail closed.
    offset = source.index(UPGRADE) + len(UPGRADE)
    marker = '\tdev_info(&client->dev, "%s\\n", __func__);'
    end = source.index(marker, offset)
    if end - offset > 1024:
        raise ValueError("Unexpected upgrade prologue")
    return (source[:end] +
            "\t/* GalWear compile-only: no firmware programming authorized. */\n"
            "\treturn false;\n" + source[end:])

def select_driver(text):
    pattern = r"(?m)^(obj-\$\(CONFIG_TOUCHSCREEN_ZXT_ZTM620\)\s*\+=\s*)zxt_ztm620_ts_renaissance\.o\s*$"
    result, count = re.subn(pattern, r"\g<1>zxt_ztm620_ts.o", text)
    if count == 0 and len(re.findall(r"(?m)^obj-\$\(CONFIG_TOUCHSCREEN_ZXT_ZTM620\)[ \t]*\+=[ \t]*zxt_ztm620_ts\.o[ \t]*$", text)) == 1:
        return text
    if count != 1:
        raise ValueError("Unexpected QPR2 touchscreen Kbuild mapping")
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--patch", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    root = a.kernel.resolve(strict=True)
    if git(root, "rev-parse", "HEAD").strip() != PIN:
        raise ValueError("Unexpected QPR2 revision")
    if git(root, "diff", "--name-only", "HEAD", "--", DRIVER, MAKEFILE, KCONFIG).strip():
        raise ValueError("Touchscreen tracked sources already modified")
    patch = a.patch.resolve(strict=True)
    driver = root / DRIVER
    kbuild = root / MAKEFILE
    if not re.search(r"(?m)^config TOUCHSCREEN_ZXT_ZTM620\s*$", (root/KCONFIG).read_text()):
        raise ValueError("Expected touchscreen Kconfig symbol missing")
    mapping = select_driver(kbuild.read_text())
    git(root, "apply", "--check", "--include=" + DRIVER, str(patch))
    git(root, "apply", "--include=" + DRIVER, str(patch))
    driver.write_text(inhibit_upgrade(driver.read_text()))
    kbuild.write_text(mapping)
    report = dict(schema=1, revision=PIN, historical_source_patch_applied=True,
                  firmware_upgrade_entry_blocked=True, firmware_safety_verified=False,
                  files={path: hashlib.sha256((root/path).read_bytes()).hexdigest()
                         for path in (DRIVER, MAKEFILE)},
                  compile_verified=False, runtime_verified=False, safe_to_flash=False)
    a.report.write_text(json.dumps(report, indent=2)+"\n")

if __name__ == "__main__":
    main()
