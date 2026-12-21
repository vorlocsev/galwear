#!/usr/bin/env python3
"""Read-only inventory of a local Pixel Watch factory ZIP."""
import argparse
import hashlib
import json
import pathlib
import tempfile
import zipfile

from formats import classify, HEADER_LIMIT

CHUNK = 1024 * 1024

def digest(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(CHUNK), b""):
        h.update(chunk)
    return h.hexdigest()

def inventory(z, prefix="", depth=0, max_nested=8 * 1024**3):
    seen = set()
    for entry in z.infolist():
        if entry.is_dir():
            continue
        if entry.filename in seen:
            raise ValueError("Duplicate ZIP member: " + entry.filename)
        seen.add(entry.filename)
        name = prefix + entry.filename
        if entry.filename.lower().endswith(".zip") and depth == 0:
            if entry.file_size > max_nested:
                raise ValueError("Nested archive exceeds configured limit")
            with tempfile.TemporaryFile() as tmp, z.open(entry) as src:
                h = hashlib.sha256()
                total = 0
                for chunk in iter(lambda: src.read(CHUNK), b""):
                    total += len(chunk)
                    if total > max_nested:
                        raise ValueError("Nested archive exceeds configured limit")
                    h.update(chunk)
                    tmp.write(chunk)
                yield {"path": name, "size": total, "sha256": h.hexdigest(), "kind": "zip"}
                tmp.seek(0)
                with zipfile.ZipFile(tmp) as nested:
                    yield from inventory(nested, name + "!/", depth + 1, max_nested)
        else:
            with z.open(entry) as src:
                header = src.read(HEADER_LIMIT)
                h = hashlib.sha256(header)
                for chunk in iter(lambda: src.read(CHUNK), b""):
                    h.update(chunk)
            is_image = name.lower().endswith(".img")
            yield {"path": name, "size": entry.file_size, "sha256": h.hexdigest(),
                   "kind": "image" if is_image else "file",
                   "format": classify(header) if is_image else None}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=pathlib.Path)
    p.add_argument("--expected-sha256")
    args = p.parse_args()
    with args.archive.open("rb") as src:
        sha = digest(src)
        if args.expected_sha256 and sha != args.expected_sha256.lower():
            p.error("Archive SHA-256 mismatch")
        src.seek(0)
        with zipfile.ZipFile(src) as z:
            entries = list(inventory(z))
    print(json.dumps({"schema": 2, "archive": args.archive.name,
                      "sha256": sha, "expected_hash_matched": bool(args.expected_sha256),
                      "device_identity_verified": False, "entries": entries}, indent=2))

if __name__ == "__main__":
    main()
