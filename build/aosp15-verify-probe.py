#!/usr/bin/env python3
import argparse
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools/factory_image"))
from elf_dynamic import inspect_dynamic

def verify(path, abi, interpreter):
    path = pathlib.Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"not a regular output: {path}")
    record = inspect_dynamic(path)
    if record.get("abi") != abi:
        raise ValueError(f"wrong ABI: {path}")
    if record.get("interpreter") != interpreter:
        raise ValueError(f"wrong Android interpreter: {path}")
    if "libbinder_ndk.so" not in record.get("needed", []):
        raise ValueError(f"missing Binder dependency: {path}")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(path=str(path), abi=abi, interpreter=interpreter,
                sha256=digest, size=path.stat().st_size,
                binder_dependency_present=True)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arm32", required=True)
    parser.add_argument("--arm64", required=True)
    args = parser.parse_args()
    outputs = [verify(args.arm32, "arm32", "/system/bin/linker"),
               verify(args.arm64, "arm64", "/system/bin/linker64")]
    print(json.dumps(dict(outputs=outputs, elf_checks_passed=True,
                          runtime_tested=False, safe_to_flash=False), indent=2))

if __name__ == "__main__":
    main()
