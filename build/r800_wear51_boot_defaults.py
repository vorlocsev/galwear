#!/usr/bin/env python3
"""Private read-only donor boot-default inputs and APEX mountpoint provenance."""
import os
from pathlib import Path
import re
import stat

from r800_wear51_sm_labeled_image import sha, read_original_xattr
from r800_graphics_donor_binding import checkout_sha

REQUIRED={"system","vendor","product","system_ext"}
ALLOWED=REQUIRED|{"odm"}
PIN=re.compile(r"[0-9a-f]{64}")
LIMIT=1024*1024


def partition_base(partition):
    base=re.sub(r"_[ab]$","",partition)
    if base not in ALLOWED:
        raise ValueError("Unexpected boot-default partition")
    return base


def select_member(partition,members):
    """Do not guess precedence when original paths have conflicting contents."""
    base=partition_base(partition)
    canonical=f"/{base}/build.prop"
    if not set(members)<={"/build.prop",canonical}:
        raise ValueError("Unexpected original build.prop member path")
    if not members:
        if base in ("system","vendor"):
            raise ValueError("Missing mandatory original build.prop: "+base)
        return None
    for row in members.values():
        if (type(row["bytes"]) is not int or not 0<row["bytes"]<=LIMIT or
                not PIN.fullmatch(row["sha256"])):
            raise ValueError("Invalid original build.prop identity")
    if len({(r["bytes"],r["sha256"]) for r in members.values()})!=1:
        raise ValueError("Ambiguous original build.prop candidates: "+base)
    preferred=canonical if base=="system" else "/build.prop"
    return preferred if preferred in members else next(iter(members))


def private_write(root,name,raw):
    target=Path(root)/name
    if not re.fullmatch(r"[a-z_]+[.](?:prop|xattr)",name):
        raise ValueError("Unexpected staged boot-default filename")
    with target.open("xb") as out:
        out.write(raw)
    target.chmod(0o400)
    if target.read_bytes()!=raw:
        raise ValueError("Boot-default readback differs")
    return target


def stage_partition_defaults(tool,image,scratch,root,partition,pin,source,members,payload):
    """Called while the pinned original partition snapshot still exists."""
    checkout_sha(source)
    base=partition_base(partition)
    root=Path(root)
    if (os.geteuid()==0 or root.is_symlink() or not root.is_dir() or
            root.stat().st_mode&0o077 or not PIN.fullmatch(pin) or set(payload)!=set(members)):
        raise ValueError("Private non-root boot-default staging required")
    path=select_member(partition,members)
    result={"partition":partition,"image_sha256":pin,"source_sha":source,
            "canonical_path":f"/{base}/build.prop","source_candidates":sorted(members),
            "build_prop_present":path is not None,"source_path":path}
    if path is not None:
        for candidate,raw in payload.items():
            row=members[candidate]
            if len(raw)!=row["bytes"] or sha(raw)!=row["sha256"] or b"\0" in raw:
                raise ValueError("Original build.prop bytes differ from inventory")
            raw.decode("utf-8")
        raw=payload[path]
        context,xattr=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
        private_write(root,base+".prop",raw)
        private_write(root,base+".xattr",xattr)
        result.update(bytes=len(raw),sha256=sha(raw),context=context,xattr_sha256=sha(xattr))
    if base=="system":
        context,xattr=read_original_xattr(tool,image,"/apex",stat.S_IFDIR,scratch)
        private_write(root,"apex.xattr",xattr)
        result["apex_mountpoint"]={"source_path":"/apex","context":context,"xattr_sha256":sha(xattr),
                                    "source_directory_observed":True,"guest_mounted":False}
    checkout_sha(source)
    return result


def read_private(root,name,digest,size=None,limit=LIMIT):
    p=Path(root)/name
    if (p.is_symlink() or not p.is_file() or p.stat().st_mode&0o222 or
            not 0<p.stat().st_size<=limit or not PIN.fullmatch(digest)):
        raise ValueError("Missing or invalid private boot-default input: "+name)
    raw=p.read_bytes()
    if sha(raw)!=digest or (size is not None and len(raw)!=size):
        raise ValueError("Private boot-default input changed: "+name)
    return raw


def verify_boot_defaults(report,root,source,factory,control):
    checkout_sha(source)
    root=Path(root)
    if (root.is_symlink() or not root.is_dir() or root.stat().st_mode&0o077 or
            report["source_sha"]!=source or report["factory_sha256"]!=factory or not PIN.fullmatch(factory) or
            control["source_sha"]!=source or
            control["status"]!="VIRT_WEAR51_ORIGINAL_PROPERTY_BOOT_DEFAULTS_CHECKPOINT_ONLY" or
            control["original_property_area_init_returned"] is not True or
            control["disk_hash_unchanged"] is not True or
            control["original_build_prop_loaded_verified"] is not False):
        raise ValueError("Same-head original property checkpoint required")
    rows={}
    files=set()
    apex=None
    for part,identity in sorted(report["partitions"].items()):
        base=partition_base(part)
        if base in rows:
            raise ValueError("Duplicate original boot-default partition")
        row=identity["boot_defaults_staging"]
        selected=select_member(part,identity["property_members"])
        if (identity["source_sha"]!=source or row["source_sha"]!=source or row["partition"]!=part or
                row["image_sha256"]!=identity["image_sha256"] or
                row["source_path"]!=selected or row["canonical_path"]!=f"/{base}/build.prop" or
                row["source_candidates"]!=sorted(identity["property_members"]) or
                row["build_prop_present"] is not (selected is not None)):
            raise ValueError("Original boot-default staging mismatch")
        if selected is not None:
            expected=identity["property_members"][selected]
            if row["sha256"]!=expected["sha256"] or row["bytes"]!=expected["bytes"]:
                raise ValueError("Boot-default member identity mismatch")
            read_private(root,base+".prop",row["sha256"],row["bytes"])
            xattr=read_private(root,base+".xattr",row["xattr_sha256"],limit=256)
            if xattr.rstrip(b"\0").decode("ascii")!=row["context"] or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]):
                raise ValueError("Original build.prop context mismatch")
            files.update((base+".prop",base+".xattr"))
        if base=="system":
            apex=row["apex_mountpoint"]
            if (identity["image_sha256"]!=control.get("system_sha256",identity["image_sha256"]) or
                    apex["source_path"]!="/apex" or apex["source_directory_observed"] is not True or
                    apex["guest_mounted"] is not False):
                raise ValueError("Original APEX directory evidence mismatch")
            raw=read_private(root,"apex.xattr",apex["xattr_sha256"],limit=256)
            if raw.rstrip(b"\0").decode("ascii")!=apex["context"] or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",apex["context"]):
                raise ValueError("Original APEX mountpoint label mismatch")
            files.add("apex.xattr")
        rows[base]=row
    if not REQUIRED<=set(rows)<=ALLOWED or apex is None or {p.name for p in root.iterdir()}!=files:
        raise ValueError("Incomplete or unexpected private boot-default input inventory")
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY",
            "source_sha":source,"factory_sha256":factory,"bootstrap_image_sha256":control["image_sha256"],
            "partitions":rows,"build_prop_count":sum(r["build_prop_present"] for r in rows.values()),
            "private_readback_verified":True,"original_apex_mountpoint":apex,
            "original_build_prop_loaded_verified":False,"apex_mounted":False,
            "property_service_ready_verified":False,"safe_to_flash":False}
