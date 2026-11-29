#!/usr/bin/env python3
"""Read-only original Wear OS 5.1 ServiceManager intake, separate from ART."""
import hashlib
import re
import subprocess
from r800_extract_ext4 import locate
from r800_framework_inventory import ext4_member, MAX_MEMBER, classify
from r800_pixel_runtime_layout import list_directory
from r800_wear51_art_dependencies import audit as dependency_audit

ROOT="system:/system/bin/servicemanager"
PATH="/system/bin/servicemanager"
CONFIGS=("/system/etc/init/servicemanager.rc",
         "/system/etc/selinux/plat_service_contexts",
         "/system/etc/selinux/plat_sepolicy.cil",
         "/system/etc/selinux/plat_file_contexts",
         "/system/etc/selinux/plat_property_contexts",
         "/system/etc/selinux/mapping/35.0.cil")
MAX_CONFIG=16*1024**2
REQUIRED_SOURCES=frozenset({"system","runtime","art"})
MAPPING="/system/etc/selinux/mapping"
ERRORS=(OSError,ValueError,RuntimeError,KeyError,OverflowError,subprocess.SubprocessError)

def config_evidence(source,path):
    if path not in CONFIGS:
        raise ValueError("Unexpected ServiceManager metadata path")
    tool,image,scratch=source
    raw=ext4_member(tool,image,path,MAX_CONFIG,scratch)
    if raw is None:
        return {"status":"NOT_FOUND"}
    if not raw:
        raise ValueError("Empty original metadata")
    row={"status":"ORIGINAL_METADATA_ONLY","bytes":len(raw),
         "sha256":hashlib.sha256(raw).hexdigest()}
    if path.endswith(".rc"):
        text=raw.decode("utf-8")
        lines=[l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        declarations=[l.split() for l in lines if l.startswith("service ")]
        matched=[l for l in declarations if len(l)>=3 and l[1]=="servicemanager"]
        row["service_declarations"]=matched
        row["expected_entrypoint"]=len(matched)==1 and matched[0][2]==PATH
        row["options"]=[l for l in lines if re.match(r"^(?:class|user|group|seclabel|critical|onrestart|task_profiles|shutdown)(?:\s|$)",l)][:32]
    elif path.endswith("plat_service_contexts"):
        text=raw.decode("utf-8")
        row["entries"]=sum(bool(l.strip()) and not l.lstrip().startswith("#") for l in text.splitlines())
        row["contains_default_service_label"]=any(l.split()==["*","u:object_r:default_android_service:s0"] for l in text.splitlines())
    return row

def mapping_inventory(source):
    """Observe actual filenames without assuming API level equals policy version."""
    tool,image,scratch=source
    listing=list_directory(tool,image,MAPPING)
    entries=listing["entries"]
    names=sorted(n for n,v in entries.items() if v.get("type")=="regular"
                 and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}[.]cil",n))
    if len(names)>128:
        raise ValueError("SELinux mapping inventory exceeds budget")
    return {"status":listing["status"],"regular_cil_names":names,
            "vendor_policy_version_verified":False,"mapping_selected":False}


def audit(sources):
    result={"status":"REVIEW_REQUIRED","root":ROOT,"entry":{},"configs":{},
            "unresolved":[],"service_manager_started":False,"context_manager_registered":False,
            "namespace_resolution_verified":False,"selinux_policy_loaded":False,
            "service_lookup_verified":False,"safe_to_flash":False}
    try:
        tool,image,scratch=sources["system"]
        for path in CONFIGS:
            try:
                result["configs"][path]=config_evidence(sources["system"],path)
            except ERRORS as exc:
                result["configs"][path]={"status":"REVIEW_REQUIRED","reason":str(exc)}
        found=locate(tool,image,PATH,MAX_MEMBER)
        if found is None:
            raise ValueError("Original regular ServiceManager ELF not observed")
        inode,size=found
        result["entry"]={"type":"regular","inode":inode,"bytes":size}
        raw=ext4_member(tool,image,PATH,MAX_MEMBER,scratch)
        if raw is None or len(raw)!=size:
            raise ValueError("Original ServiceManager inode bytes unavailable")
        info=classify(PATH,raw)
        result["original_elf"]=info
        try:
            result["mapping_inventory"]=mapping_inventory(sources["system"])
        except ERRORS as exc:
            result["mapping_inventory"]={"status":"REVIEW_REQUIRED","reason":str(exc)}
        result["available_sources"]=sorted(sources)
        result["missing_required_sources"]=sorted(REQUIRED_SOURCES-set(sources))
        if result["missing_required_sources"]:
            raise ValueError("Original Runtime and ART sources not yet available")
        if info["abi"]!="arm" or info["elf_type"]!="ET_DYN":
            raise ValueError("Expected original ARM32 ServiceManager PIE")
        # Existing default bounded graph, independent of ART and Zygote roots.
        graph=dependency_audit(sources,roots=(ROOT,))
        result["graph"]=graph
        result["unresolved"]=[e for e in graph["edges"] if not e["eligible_candidates"]]
        root=graph["objects"].get(ROOT)
        result["root_elf"]=root
        result["counts"]=graph["counts"]
        result["review"]=graph["review"]
        if root is None or root["bytes"]!=size or root["sha256"]!=info["sha256"]:
            raise ValueError("ServiceManager ELF missing or size mismatch")
        rc=result["configs"][CONFIGS[0]]
        if not graph["review"] and not result["unresolved"] and rc.get("expected_entrypoint") is True:
            result["status"]="ORIGINAL_SERVICE_MANAGER_STATIC_CANDIDATES_ONLY"
    except ERRORS as exc:
        result["reason"]=str(exc)
    return result
