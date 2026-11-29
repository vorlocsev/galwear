#!/usr/bin/env python3
"""Read-only split Android 15 SELinux policy provenance, not policy acceptance."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from r800_extract_ext4 import snapshot_image, command
from r800_framework_inventory import ext4_member
from r800_pixel_runtime_layout import list_directory
from r800_donor_preflight import digest

MAX_MEMBER=32*1024**2
MAX_TOTAL=96*1024**2
PARTITIONS={"system","vendor","product","system_ext","odm"}
NAME=re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
VERSION=re.compile(r"(?:[0-9]{2}[.]0|[0-9]{6})")
ERRORS=(OSError,ValueError,RuntimeError,KeyError,OverflowError,subprocess.SubprocessError)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def allowed(name):
    return bool(NAME.fullmatch(name) and (
        name.endswith((".cil","_contexts",".sha256",".txt")) or
        name in ("precompiled_sepolicy","plat_sepolicy_vers.txt")))

def verify_empty(tool,image,path,entry):
    """Independently verify empty optional policy text; never relax generic donor reads."""
    stat=command(tool,image,"stat "+path)
    match=re.search(r"Inode:\s+(\d+)\s+Type:\s+(\w+)",stat.stdout)
    size=re.search(r"\bSize:\s+(\d+)",stat.stdout)
    if ("File not found" in stat.stderr or not match or not size
            or match[2]!="regular" or int(match[1])!=entry.get("inode")
            or int(size[1])!=0):
        raise ValueError("Empty policy member identity mismatch: "+path)


def observe(source,base):
    tool,image,scratch=source
    result={"status":"REVIEW_REQUIRED","root":base,"members":{},"directories":{},"bytes":0}
    for path in (base,base+"/mapping"):
        listing=list_directory(tool,image,path)
        result["directories"][path]={"status":listing["status"],"entries":sorted(listing["entries"])}
        if len(listing["entries"])>256:
            raise ValueError("SELinux directory exceeds inventory bound")
        for name,entry in sorted(listing["entries"].items()):
            if not allowed(name):
                continue
            member=path+"/"+name
            row={"status":"REVIEW_REQUIRED","entry":entry}
            result["members"][member]=row
            if entry.get("type")!="regular":
                row["reason"]="Nonregular policy member not followed"
                continue
            if entry.get("bytes")==0 and name.endswith((".cil","_contexts")):
                verify_empty(tool,image,member,entry)
                row.update(status="ORIGINAL_EMPTY_TEXT_ONLY",bytes=0,sha256=sha(b""))
                continue
            raw=ext4_member(tool,image,member,MAX_MEMBER,scratch)
            if raw is None or not raw or len(raw)>MAX_TOTAL-result["bytes"]:
                raise ValueError("Policy member unavailable or exceeds bound")
            result["bytes"]+=len(raw)
            row.update(status="ORIGINAL_METADATA_ONLY",bytes=len(raw),sha256=sha(raw))
            if name=="plat_sepolicy_vers.txt":
                value=raw.decode("ascii").strip()
                if not VERSION.fullmatch(value):
                    raise ValueError("Unrecognized original vendor policy version")
                row["policy_version"]=value
            elif name.endswith(".sha256"):
                value=raw.decode("ascii").strip()
                if re.fullmatch(r"[a-f0-9]{64}",value):
                    row["declared_sha256"]=value
            elif name=="precompiled_sepolicy":
                # SELinux binary header: magic, string length, identifier,
                # version. Record header only, not a loaded/validated policy.
                import struct
                if len(raw)>=16:
                    magic,length=struct.unpack_from("<II",raw)
                    if magic==0xf97cff8c and 1<=length<=64 and len(raw)>=12+length:
                        row["binary_policy_version"]=struct.unpack_from("<I",raw,8+length)[0]
            elif name.endswith(".cil"):
                try:
                    raw.decode("utf-8")
                    row["cil_text_observed"]=b"\0" not in raw
                except UnicodeError:
                    row["cil_text_observed"]=False
    result["status"]="ORIGINAL_SPLIT_POLICY_METADATA_ONLY" if result["members"] else "NOT_FOUND"
    return result

def inspect_partition(image,pin,name,scratch,filesystem):
    part=re.sub(r"_[ab]$","",name)
    result={"partition":name,"image_sha256":pin,"filesystem":filesystem,
            "status":"REVIEW_REQUIRED","roots":{},"safe_to_flash":False}
    if part not in PARTITIONS:
        result["reason"]="Partition outside selected split policy set"
        return result
    if filesystem!="EXT4":
        result["reason"]="Non-EXT4 policy partition not inspected"
        return result
    try:
        tool=shutil.which("debugfs")
        if not tool:
            raise ValueError("debugfs unavailable")
        with tempfile.TemporaryDirectory(prefix="wear51-policy-",dir=scratch) as tmp:
            work=Path(tmp)
            private=work/"partition.img"
            snapshot_image(image,private,pin)
            # Original logical partition can be rooted at / or at /partition.
            for base in ("/etc/selinux","/"+part+"/etc/selinux"):
                result["roots"][base]=observe((tool,private,work),base)
            if digest(private,4*1024**3)["sha256"]!=pin or digest(image,4*1024**3)["sha256"]!=pin:
                raise ValueError("Policy partition identity changed")
        result["status"]="ORIGINAL_PARTITION_POLICY_METADATA_ONLY"
    except ERRORS as exc:
        result["reason"]=str(exc)
    return result

def summarize(parts,source,factory):
    versions=set()
    mappings={}
    binaries=[]
    incomplete=[]
    for part,record in sorted(parts.items()):
        if re.sub(r"_[ab]$","",part) not in PARTITIONS:
            continue
        if record.get("status")!="ORIGINAL_PARTITION_POLICY_METADATA_ONLY":
            incomplete.append(part)
            continue
        for root,row in record.get("roots",{}).items():
            for path,member in row.get("members",{}).items():
                if member.get("status")!="ORIGINAL_METADATA_ONLY":
                    continue
                if re.sub(r"_[ab]$","",part) in ("vendor","odm") and "policy_version" in member:
                    versions.add(member["policy_version"])
                if (re.sub(r"_[ab]$","",part)=="system" and "/mapping/" in path
                        and member.get("cil_text_observed") is True):
                    inode=member.get("entry",{}).get("inode")
                    candidate={"partition":part,"path":path,"sha256":member["sha256"],
                               "inode":inode,"aliases":[path]}
                    bucket=mappings.setdefault(path.rsplit("/",1)[-1],[])
                    same=next((x for x in bucket if x["partition"]==part
                               and x["sha256"]==member["sha256"]
                               and (x["path"]==path or
                                    (type(inode) is int and inode>0 and x["inode"]==inode))),None)
                    if same is None:
                        bucket.append(candidate)
                    elif path not in same["aliases"]:
                        same["aliases"].append(path)
                if path.endswith("/precompiled_sepolicy"):
                    binaries.append({"partition":part,"path":path,"sha256":member["sha256"],
                                     "binary_policy_version":member.get("binary_policy_version")})
    version=next(iter(versions)) if len(versions)==1 else None
    candidates=mappings.get(version+".cil",[]) if version else []
    match=candidates[0] if len(candidates)==1 and not incomplete else None
    return {"status":"ORIGINAL_SPLIT_SELINUX_INVENTORY_ONLY","source_sha":source,
            "factory_sha256":factory,"partitions":parts,"vendor_policy_versions":sorted(versions),
            "matching_platform_mapping":match,"platform_mapping_candidates":candidates,
            "incomplete_policy_partitions":incomplete,"precompiled_policy_candidates":binaries,
            "mapping_selected_for_boot":False,"policy_compiled":False,"policy_loaded":False,
            "enforcing_verified":False,"service_manager_started":False,"safe_to_flash":False}
