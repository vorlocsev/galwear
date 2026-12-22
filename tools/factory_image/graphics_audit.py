#!/usr/bin/env python3
"""Read-only graphics inventory of explicitly supplied, local partition trees."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

PARTITIONS = ("system", "system_ext", "product", "vendor", "odm")
MAX_FILES = 100000
MAX_ELF = 256 * 1024**2
MAX_XML = 2 * 1024**2
GRAPHICS = re.compile(r"mali|gralloc|hwcomposer|graphics[._-](?:composer|allocator|mapper)|"
                      r"^(?:lib(?:EGL|GLES|vulkan|gui|ui|sync|nativewindow)|surfaceflinger)", re.I)

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def walk(root):
    count = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(directory)/d).is_symlink())
        for name in sorted(files):
            count += 1
            if count > MAX_FILES:
                raise ValueError("File inventory limit exceeded")
            path = Path(directory)/name
            if not path.is_symlink() and path.is_file():
                yield path

def elf_info(path):
    if path.stat().st_size > MAX_ELF:
        raise ValueError("ELF size limit exceeded: " + path.name)
    with path.open("rb") as f:
        if f.read(4) != b"\x7fELF":
            return None
    data = subprocess.check_output(["readelf", "-h", "-d", "-W", str(path)],
                                   text=True, timeout=30, env={**os.environ, "LC_ALL":"C"})
    def field(name):
        match = re.search(r"(?m)^\s*" + name + r":\s*(.*?)\s*$", data)
        return match[1] if match else None
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", data)
    sonames = re.findall(r"\(SONAME\).*?\[([^\]]+)\]", data)
    return dict(elf_class=field("Class"), machine=field("Machine"),
                needed=sorted(set(needed)), soname=sonames[0] if sonames else None,
                sha256=digest(path), bytes=path.stat().st_size)

def vintf_entries(path):
    if path.stat().st_size > MAX_XML:
        raise ValueError("VINTF XML size limit exceeded")
    data = path.read_bytes()
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ValueError("DTD and XML entities forbidden")
    tree = ET.fromstring(data)
    result = []
    for hal in tree.findall(".//hal"):
        name = hal.findtext("name", "")
        if name.startswith("android.hardware.graphics."):
            result.append(dict(name=name, format=hal.get("format"),
                               versions=[v.text for v in hal.findall("version")],
                               fqnames=[v.text for v in hal.findall("fqname")],
                               interfaces=[dict(name=i.findtext("name"),
                                                instances=[v.text for v in i.findall("instance")])
                                           for i in hal.findall("interface")]))
    return result

def audit(roots):
    rows = []
    manifests = []
    # Candidate providers are basename matches, not proof of linker namespaces.
    providers = collections.defaultdict(list)
    for partition, root in sorted(roots.items()):
        if partition not in PARTITIONS or root.is_symlink() or not root.is_dir():
            raise ValueError("Invalid partition root")
        for path in walk(root):
            relative = path.relative_to(root)
            key = partition + ":/" + relative.as_posix()
            if ".so" in path.name:
                providers[path.name].append((key, path))
            if GRAPHICS.search(path.name) and (".so" in path.name or "bin" in relative.parts):
                info = elf_info(path)
                if info:
                    rows.append(dict(path=key, **info))
            if path.suffix == ".xml" and "vintf" in relative.parts:
                manifests.extend(dict(path=key, **entry) for entry in vintf_entries(path))
    cache = {}
    for row in rows:
        deps = {}
        for name in row["needed"]:
            matches = []
            for key, path in providers.get(name, []):
                if key not in cache:
                    cache[key] = elf_info(path)
                candidate = cache[key]
                if candidate and candidate["elf_class"] == row["elf_class"] and candidate["machine"] == row["machine"]:
                    matches.append(key)
            deps[name] = sorted(matches)
        row["same_abi_basename_candidates"] = deps
        row["no_candidate_in_supplied_roots"] = sorted(n for n, matches in deps.items() if not matches)
    return dict(schema=1, supplied_partitions=sorted(roots),
                absent_partitions=sorted(set(PARTITIONS)-set(roots)),
                vendor_supplied="vendor" in roots, graphics_elf=rows,
                graphics_vintf=manifests, metadata_only=True,
                symlinks_followed=False, ap_extraction_performed=False,
                factory_identity_verified=False, linker_namespace_verified=False,
                factory_userspace_abi_verified=False, hardware_tested=False,
                safe_to_flash=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in PARTITIONS:
        p.add_argument("--"+name, type=Path)
    args = p.parse_args()
    roots = {name:getattr(args,name) for name in PARTITIONS if getattr(args,name) is not None}
    if not roots:
        p.error("Supply at least one extracted partition root")
    print(json.dumps(audit(roots), indent=2))

if __name__ == "__main__":
    main()
