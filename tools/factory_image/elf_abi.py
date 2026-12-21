"""Inspect ELF identity and header fields, not runtime compatibility."""
import struct
from pathlib import Path

def inspect_header(data):
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValueError("Not an ELF file")
    cls, encoding, version = data[4:7]
    if cls not in (1, 2) or encoding not in (1, 2) or version != 1:
        raise ValueError("Unsupported ELF identity")
    endian = "<" if encoding == 1 else ">"
    fmt = endian + ("HHIIIIIHHHHHH" if cls == 1 else "HHIQQQIHHHHHH")
    size = 16 + struct.calcsize(fmt)
    if len(data) < size:
        raise ValueError("Truncated ELF header")
    fields = struct.unpack_from(fmt, data, 16)
    kind, machine, ver = fields[:3]
    if ver != 1 or fields[7] != size:
        raise ValueError("Invalid ELF header")
    abi = {(1, 40, 1): "arm32", (2, 183, 1): "arm64"}.get((cls, machine, encoding), "other")
    return {"bits": 32 if cls == 1 else 64, "machine": machine,
            "endianness": "little" if encoding == 1 else "big",
            "type": {1:"relocatable", 2:"executable", 3:"shared_or_pie", 4:"core"}.get(kind, "other"),
            "abi": abi, "flags": fields[6], "runtime_compatibility_verified": False}

def inspect_file(path):
    with Path(path).open("rb") as src:
        return inspect_header(src.read(64))
