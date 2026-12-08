#!/usr/bin/env python3
"""Read-only, bounded Android boot ramdisk metadata and exact root RC intake."""
import gzip
import io
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import struct
import subprocess
import tempfile

from r800_graphics_donor_binding import checkout_sha
from r800_wear51_sm_labeled_image import sha
from r800_wear51_boot_script import lexical_hints, MAX_RC

MAX_BOOT=128*1024**2
MAX_RAMDISK=64*1024**2
PIN=re.compile(r"[a-f0-9]{64}")


def align(n,a):
    return (n+a-1)//a*a


def boot_ramdisk(raw):
    """Only the header/kernel/ramdisk span; no AVB or complete image validation."""
    if not 44<=len(raw)<=MAX_BOOT or raw[:8]!=b"ANDROID!":
        raise ValueError("Invalid Android boot container")
    def u32(off):
        return struct.unpack_from("<I",raw,off)[0]
    version=u32(40)
    if version not in range(5):
        raise ValueError("Unsupported Android boot header version")
    kernel=u32(8)
    if version<=2:
        page=u32(36)
        size=u32(16)
        minimum=(1632,1648,1660)[version]
        if page not in (2048,4096,8192,16384,32768,65536) or len(raw)<minimum:
            raise ValueError("Invalid legacy boot header geometry")
        if version and u32(1644)!=minimum:
            raise ValueError("Unexpected legacy boot header size")
    else:
        page=4096
        size=u32(12)
        minimum=(1580,1584)[version-3]
        if len(raw)<minimum or u32(20)!=minimum or any(raw[24:40]):
            raise ValueError("Invalid modern boot header geometry")
    offset=page+align(kernel,page)
    if minimum>page or page+kernel>len(raw) or offset>len(raw) or size>MAX_RAMDISK or offset+size>len(raw):
        raise ValueError("Boot ramdisk span outside container")
    return {"header_version":version,"header_page_bytes":page,"kernel_bytes":kernel,
            "ramdisk_offset":offset,"ramdisk_bytes":size},raw[offset:offset+size]


def boot_hardware_hints(raw,version):
    """Only unquoted literal androidboot.hardware tokens in bounded header fields."""
    fields=(("cmdline",raw[64:576]),("extra_cmdline",raw[608:1632])) if version<=2 else (
        ("cmdline",raw[44:1580]),)
    candidates=[]
    for field,data in fields:
        # A non-NUL-terminated field might split a token; do not infer a value.
        if b"\0" not in data:
            continue
        value,padding=data.split(b"\0",1)
        if any(padding):
            continue
        for token in value.split():
            match=re.fullmatch(rb"androidboot\.hardware=([A-Za-z0-9_.-]{1,128})",token)
            if match:
                candidates.append({"field":field,"value":match[1].decode("ascii")})
    return candidates


def decompress(blob):
    if blob.startswith((b"070701",b"070702")):
        return "newc",blob
    if blob.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(blob)) as stream:
            out=stream.read(MAX_RAMDISK+1)
        kind="gzip"
    elif blob.startswith((b"\x02\x21\x4c\x18",b"\x04\x22\x4d\x18")):
        tool=shutil.which("lz4")
        if not tool:
            raise ValueError("Host lz4 decoder unavailable")
        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_RAMDISK+1,MAX_RAMDISK+1))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        with tempfile.TemporaryFile() as output,tempfile.TemporaryFile() as err:
            proc=subprocess.run([tool,"-d","-c"],input=blob,stdout=output,stderr=err,
                                preexec_fn=limits,timeout=30,check=False)
            output.seek(0)
            out=output.read(MAX_RAMDISK+1)
            if proc.returncode:
                raise ValueError("LZ4 ramdisk decode failed or exceeded budget")
        kind="lz4"
    else:
        raise ValueError("Unsupported ramdisk compression")
    if not 0<len(out)<=MAX_RAMDISK:
        raise ValueError("Decoded ramdisk exceeds budget")
    return kind,out


def inspect_newc(raw):
    """Single newc archive only; never materialize arbitrary archive paths."""
    if not 0<len(raw)<=MAX_RAMDISK:
        raise ValueError("Invalid ramdisk length")
    pos=0
    names=set()
    selected=None
    root_kind="ABSENT"
    while pos<len(raw):
        if pos+110>len(raw) or raw[pos:pos+6] not in (b"070701",b"070702"):
            raise ValueError("Invalid ramdisk newc header")
        header=raw[pos+6:pos+110]
        if not re.fullmatch(rb"[0-9a-fA-F]{104}",header):
            raise ValueError("Invalid ramdisk newc fields")
        f=[int(header[i:i+8],16) for i in range(0,104,8)]
        mode,length,namesize=f[1],f[6],f[11]
        start=pos+110
        data=align(start+namesize,4)
        end=data+length
        nxt=align(end,4)
        if not 1<=namesize<=1024 or nxt>len(raw):
            raise ValueError("Truncated ramdisk entry")
        name=raw[start:start+namesize]
        if not name.endswith(b"\0") or b"\0" in name[:-1] or any(raw[start+namesize:data]) or any(raw[end:nxt]):
            raise ValueError("Invalid ramdisk name or padding")
        name=name[:-1].decode("utf-8")
        if raw[pos:pos+6]==b"070702":
            if f[12]!=(sum(memoryview(raw)[data:end])&0xffffffff):
                raise ValueError("Ramdisk CRC mismatch")
        elif f[12]:
            raise ValueError("Unexpected newc checksum")
        if name=="TRAILER!!!":
            if length or any(raw[nxt:]):
                raise ValueError("Unsupported trailing ramdisk payload")
            return {"entry_count":len(names),"root_import_kind":root_kind,
                    "root_import_present":root_kind!="ABSENT"},selected
        if name.startswith("./"):
            name=name[2:]
        if (not name or name.startswith("/") or
                (name!="." and any(p in ("",".","..") for p in name.split("/"))) or
                name in names or len(names)>=32768):
            raise ValueError("Invalid or duplicate ramdisk pathname")
        names.add(name)
        if name=="init.environ.rc":
            if stat.S_ISREG(mode) and f[4]==1 and 0<length<=MAX_RC:
                selected=raw[data:end]
                root_kind="REGULAR_SINGLE_LINK"
            else:
                root_kind="UNSUPPORTED_INODE"
        pos=nxt
    raise ValueError("Ramdisk CPIO trailer missing")


def audit(path,identity,source,factory,output):
    checkout_sha(source)
    path,output=Path(path),Path(output)
    if (os.geteuid()==0 or not PIN.fullmatch(factory) or not PIN.fullmatch(identity["sha256"]) or
            path.is_symlink() or not path.is_file() or
            identity["format"]!="android_boot_container" or
            not 0<identity["bytes"]<=MAX_BOOT or path.stat().st_size!=identity["bytes"] or
            output.parent.is_symlink() or not output.parent.is_dir() or output.parent.stat().st_mode&0o077):
        raise ValueError("Private pinned boot image required")
    with path.open("rb") as stream:
        raw=stream.read(MAX_BOOT+1)
    if len(raw)!=identity["bytes"] or sha(raw)!=identity["sha256"]:
        raise ValueError("Original boot image identity mismatch")
    geometry,blob=boot_ramdisk(raw)
    report={"status":"ORIGINAL_BOOT_RAMDISK_METADATA_ONLY","source_sha":source,
            "factory_sha256":factory,"boot_sha256":identity["sha256"],**geometry,
            "boot_header_hardware_candidates":boot_hardware_hints(raw,geometry["header_version"]),
            "boot_header_hardware_effective_verified":False,
            "ramdisk_sha256":sha(blob),"root_import_path":"/init.environ.rc",
            "root_import_present":False,"root_import_retained":False,
            "root_import_absence_verified":False,"ramdisk_archive_parsed":False,
            "avb_verified":False,"kernel_executed":False,"hardware_tested":False,"safe_to_flash":False}
    if not blob:
        report.update(ramdisk_compression="none",root_import_kind="NO_RAMDISK")
    else:
        try:
            kind,decoded=decompress(blob)
            entries,selected=inspect_newc(decoded)
        except (ValueError,OSError,EOFError,subprocess.SubprocessError) as exc:
            report.update(status="ORIGINAL_BOOT_RAMDISK_REVIEW_REQUIRED",reason=str(exc))
        else:
            report.update(entries,ramdisk_compression=kind,ramdisk_decoded_sha256=sha(decoded),
                          ramdisk_decoded_bytes=len(decoded),ramdisk_archive_parsed=True,
                          root_import_absence_verified=entries["root_import_kind"]=="ABSENT")
            if selected is not None:
                hints=lexical_hints(selected)
                output.mkdir(mode=0o700,exist_ok=False)
                target=output/"init.environ.rc"
                with target.open("xb") as out:
                    out.write(selected)
                target.chmod(0o400)
                if target.read_bytes()!=selected:
                    raise ValueError("Root import readback mismatch")
                report.update(root_import_retained=True,root_import_bytes=len(selected),
                              root_import_sha256=sha(selected),root_import_lexical_hints=hints)
    with path.open("rb") as stream:
        if sha(stream.read(MAX_BOOT+1))!=identity["sha256"]:
            raise ValueError("Original boot image changed")
    checkout_sha(source)
    return report
