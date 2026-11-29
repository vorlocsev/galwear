#!/usr/bin/env python3
"""Experimental static compile of explicitly selected original Wear 5.1 CIL.
No host/guest policy load, no neverallow bypass, no binary publication.
"""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from r800_extract_ext4 import snapshot_image
from r800_framework_inventory import ext4_member
from r800_donor_preflight import digest
from r800_android_sepolicy_audit import header

VERSION="202404"
LAYOUT={
    "system":("plat_sepolicy.cil","mapping/202404.cil"),
    "system_ext":("system_ext_sepolicy.cil","mapping/202404.cil"),
    "product":("product_sepolicy.cil","mapping/202404.cil"),
    "vendor":("plat_pub_versioned.cil","vendor_sepolicy.cil"),
}
MAX_FILE=8*1024**2
MAX_TOTAL=32*1024**2

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def select(record,relative):
    part=re.sub(r"_[ab]$","",record["partition"])
    if record.get("status")!="ORIGINAL_PARTITION_POLICY_METADATA_ONLY":
        raise ValueError("Incomplete partition inventory")
    found=[]
    for base,row in record["roots"].items():
        if base not in ("/etc/selinux","/"+part+"/etc/selinux"):
            continue
        path=base+"/"+relative
        m=row["members"].get(path)
        if m is None:
            continue
        if (m.get("status")!="ORIGINAL_METADATA_ONLY" or m.get("cil_text_observed") is not True
                or m.get("entry",{}).get("type")!="regular"
                or type(m["entry"].get("inode")) is not int or m["entry"]["inode"]<=0
                or not re.fullmatch(r"[a-f0-9]{64}",m.get("sha256",""))
                or not 0<m.get("bytes",0)<=MAX_FILE):
            raise ValueError("Unverified CIL member: "+path)
        found.append((path,m))
    if not found or len({(m["entry"]["inode"],m["sha256"],m["bytes"]) for _,m in found})!=1:
        raise ValueError("Missing or ambiguous CIL member: "+part+"/"+relative)
    return found[0]

def stage(image,pin,record,root):
    part=re.sub(r"_[ab]$","",record["partition"])
    if part not in LAYOUT:
        return []
    if pin!=record["image_sha256"]:
        raise ValueError("Partition pin mismatch")
    tool=shutil.which("debugfs")
    if not tool:
        raise ValueError("debugfs unavailable")
    rows=[]
    with tempfile.TemporaryDirectory(prefix="wear51-cil-read-",dir=root) as tmp:
        work=Path(tmp)
        private=work/"partition.img"
        snapshot_image(image,private,pin)
        for i,relative in enumerate(LAYOUT[part]):
            path,m=select(record,relative)
            raw=ext4_member(tool,private,path,MAX_FILE,work)
            if raw is None or len(raw)!=m["bytes"] or sha(raw)!=m["sha256"] or b"\0" in raw:
                raise ValueError("Original CIL identity mismatch")
            raw.decode("utf-8")
            filename=part+"-"+str(i)+".cil"
            with (root/filename).open("xb") as out:
                out.write(raw)
            rows.append({"partition":record["partition"],"relative":relative,
                         "path":path,"filename":filename,"sha256":sha(raw),"bytes":len(raw)})
        if digest(private,4*1024**3)["sha256"]!=pin or digest(image,4*1024**3)["sha256"]!=pin:
            raise ValueError("Partition changed during extraction")
    return rows

def compile_selected(inventory,rows,root,tool):
    result={"status":"REVIEW_REQUIRED","source_sha":inventory["source_sha"],
            "factory_sha256":inventory["factory_sha256"],"inputs":rows,
            "neverallow_disabled":False,"policy_compiled":False,"policy_loaded":False,
            "android_policy_verified":False,"enforcing_verified":False,"safe_to_flash":False}
    try:
        if inventory["vendor_policy_versions"]!=[VERSION] or not inventory["matching_platform_mapping"] or inventory["incomplete_policy_partitions"]:
            raise ValueError("Original split policy inventory incomplete")
        if not tool:
            raise ValueError("secilc unavailable")
        tool=Path(tool).resolve(strict=True)
        tool_sha=sha(tool.read_bytes())
        expected=[(p,r) for p,items in LAYOUT.items() for r in items]
        by_key={}
        total=0
        for row in rows:
            part=re.sub(r"_[ab]$","",row["partition"])
            key=(part,row["relative"])
            if key not in expected or key in by_key:
                raise ValueError("Unexpected or duplicate staged CIL")
            filename=part+"-"+str(LAYOUT[part].index(row["relative"]))+".cil"
            path=root/filename
            if row["filename"]!=filename or path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_FILE:
                raise ValueError("Invalid staged CIL")
            raw=path.read_bytes()
            if len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                raise ValueError("Staged CIL changed")
            total+=len(raw)
            by_key[key]=path
        if set(by_key)!=set(expected) or total>MAX_TOTAL:
            raise ValueError("Incomplete or oversized CIL input set")
        versions={x["binary_policy_version"] for x in inventory["precompiled_policy_candidates"]
                  if x.get("binary_policy_version") is not None}
        if versions!={30}:
            raise ValueError("Unexpected original binary policy version")
        mapping=inventory["matching_platform_mapping"]
        if next(r["sha256"] for r in rows if re.sub(r"_[ab]$","",r["partition"])=="system" and r["relative"]=="mapping/202404.cil")!=mapping["sha256"]:
            raise ValueError("Platform mapping identity mismatch")
        with tempfile.TemporaryDirectory(prefix="wear51-cil-compile-",dir=root) as tmp:
            work=Path(tmp)
            policy=work/"policy"
            cmd=[str(tool),"-m","-M","true","-G","-c","30","-o",str(policy),"-f",str(work/"contexts"),
                 *[str(by_key[k]) for k in expected]]
            run=subprocess.run(cmd,cwd=work,capture_output=True,timeout=90,check=False)
            result.update(compiler_sha256=tool_sha,compiler_exit_code=run.returncode,
                          diagnostic=run.stderr[-8192:].decode("utf-8","replace"))
            if sha(tool.read_bytes())!=tool_sha:
                raise ValueError("Compiler changed")
            for row in rows:
                if sha((root/row["filename"]).read_bytes())!=row["sha256"]:
                    raise ValueError("Input changed during compilation")
            if run.returncode==0:
                if policy.is_symlink() or not policy.is_file() or not 0<policy.stat().st_size<=MAX_TOTAL:
                    raise ValueError("Invalid compiler output")
                raw=policy.read_bytes()
                result["policy_header"]=header(raw)
                result.update(status="ORIGINAL_SELECTED_CIL_COMPILED_STATIC_ONLY",
                              policy_sha256=sha(raw),policy_bytes=len(raw),policy_compiled=True)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
