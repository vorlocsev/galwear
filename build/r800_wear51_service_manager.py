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
BOOTSTRAP_LINKER="/system/bin/bootstrap/linker"
BOOTSTRAP_LIBS=tuple("/system/lib/bootstrap/"+n for n in ("libc.so","libdl.so","libdl_android.so","libm.so"))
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


def bootstrap_inventory(source,original):
    """Read the actual early-init interpreter separately from Runtime APEX."""
    from r800_wear51_sm_system import elf_interpreter
    path=elf_interpreter(original)
    row={"pt_interp":path,"status":"REVIEW_REQUIRED","bootstrap_linker_executed":False,
         "complete_original_bootstrap_set":False,"library_members":{}}
    if path!="/system/bin/bootstrap/linker":
        row["reason"]="Unexpected original interpreter path"
        return row
    tool,image,scratch=source
    try:
        # Listing the exact small directory preserves symlink/regular evidence.
        listing=list_directory(tool,image,"/system/bin/bootstrap")
        row["directory_status"]=listing["status"]
        row["entry"]=listing["entries"].get("linker")
        if not row["entry"] or row["entry"].get("type")!="regular":
            row["reason"]="Original bootstrap linker not confirmed as regular file"
            return row
        raw=ext4_member(tool,image,path,MAX_MEMBER,scratch)
        if raw is None:
            raise ValueError("Bootstrap linker missing")
        info=classify(path,raw)
        row["elf"]=info
        row["status"]="ORIGINAL_BOOTSTRAP_LINKER_STATIC_ONLY" if info["abi"]=="arm" and info["elf_type"]=="ET_DYN" else "REVIEW_REQUIRED"
        libs=list_directory(tool,image,"/system/lib/bootstrap")
        row["bootstrap_lib_directory"]={"status":libs["status"],"entries":sorted(libs["entries"]),
                                        "types":{n:v.get("type") for n,v in libs["entries"].items()}}
        for member in BOOTSTRAP_LIBS:
            name=member.rsplit("/",1)[-1]
            entry=libs["entries"].get(name,{})
            record={"status":"REVIEW_REQUIRED","entry":entry}
            row["library_members"][member]=record
            if entry.get("type")!="regular":
                record["reason"]="Expected original regular bootstrap library"
                continue
            data=ext4_member(tool,image,member,MAX_MEMBER,scratch)
            if data is None:
                record["reason"]="Original bootstrap library missing"
                continue
            elf=classify(member,data)
            record["elf"]=elf
            if elf.get("abi")=="arm" and elf.get("elf_type")=="ET_DYN" and elf.get("soname")==name:
                record["status"]="ORIGINAL_BOOTSTRAP_LIBRARY_STATIC_ONLY"
        row["complete_original_bootstrap_set"]=(
            row["status"]=="ORIGINAL_BOOTSTRAP_LINKER_STATIC_ONLY" and
            libs["status"]=="DIRECTORY_OBSERVED" and
            set(row["library_members"])==set(BOOTSTRAP_LIBS) and
            all(r["status"]=="ORIGINAL_BOOTSTRAP_LIBRARY_STATIC_ONLY" for r in row["library_members"].values()))
    except ERRORS as exc:
        row["reason"]=str(exc)
    return row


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
            result["bootstrap_inventory"]=bootstrap_inventory(sources["system"],raw)
        except ERRORS as exc:
            result["bootstrap_inventory"]={"status":"REVIEW_REQUIRED","reason":str(exc)}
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



def evaluate_linker(rc,out,err,records,timeout,capped,staged):
    """Require original resolved paths and all direct dependencies separately."""
    combined=out+"\n"+err+"\n"+"\n".join(r["message"] for r in records)
    resolved=re.findall(r"(?m)^\s*(\S+)\s+=>\s+(/\S+)\s+\(",out)
    paths={p for _,p in resolved}
    required={"/system/lib/libbinder.so","/system/lib/libselinux.so",
              "/apex/com.android.runtime/lib/bionic/libc.so"}
    marker=(rc==0 and required<=paths<=set(staged) and all(
        p.rsplit("/",1)[-1]==n for n,p in resolved))
    clean=not timeout and not capped and not re.search(
        r"CANNOT LINK EXECUTABLE|cannot locate symbol|uncaught target signal|fatal signal|=>\s*not found",
        combined,re.I)
    return ("MARKER_PASS" if clean and marker else "REVIEW_REQUIRED"),marker,sorted(paths)


def linker_probe(sources,closure,scratch,qemu_compare):
    """Original linker --list only; never execute servicemanager main."""
    import os
    import json
    from pathlib import Path
    import shutil
    import tempfile
    from r800_wear51_art_probe import guest_path, zygote_config, run_case, LINKER, STUB
    from r800_wear51_art_dependencies import MAX_OBJECTS, MAX_BYTES
    result={"status":"REVIEW_REQUIRED","service_manager_started":False,
            "context_manager_registered":False,"service_lookup_verified":False,
            "selinux_policy_loaded":False,"safe_to_flash":False}
    try:
        if os.geteuid()==0 or closure["status"]!="ORIGINAL_SERVICE_MANAGER_STATIC_CANDIDATES_ONLY":
            raise ValueError("Original static graph and non-root runner required")
        graph=closure["graph"]
        objects=graph["objects"]
        if (graph["roots"]!=[ROOT] or graph["review"] or closure["unresolved"]
                or any(not e["eligible_candidates"] for e in graph["edges"])
                or not {ROOT,LINKER}<=objects.keys() or len(objects)>MAX_OBJECTS):
            raise ValueError("Incomplete independent ServiceManager graph")
        work=Path(qemu_compare)
        qemu=work/"extracted/usr/bin/qemu-arm-static"
        meta=json.loads((work/"comparator.json").read_text())
        def sha(raw):
            return hashlib.sha256(raw).hexdigest()
        if (qemu.is_symlink() or not qemu.is_file() or sha(qemu.read_bytes())!=meta["qemu_sha256"]
                or meta["host_install_performed"] is not False):
            raise ValueError("QEMU comparator provenance mismatch")
        if (subprocess.check_output([str(qemu),"--version"],text=True,timeout=10).splitlines()[0]!=meta["qemu_version"]
                or not meta["qemu_version"].startswith("qemu-arm version 8.2.2")):
            raise ValueError("Unexpected QEMU comparator version")
        bwrap=shutil.which("bwrap")
        if not bwrap:
            raise ValueError("Sandbox unavailable")
        with tempfile.TemporaryDirectory(prefix="wear51-sm-link-",dir=scratch) as tmp:
            private=Path(tmp)
            guest=private/"guest"
            for path in ("system/bin","system/lib","dev","proc","tmp","data","linkerconfig"):
                (guest/path).mkdir(parents=True,exist_ok=True)
            (guest/"qemu").touch()
            staged={}
            total=0
            for key,row in sorted(objects.items()):
                if key==STUB:
                    continue
                label,path=key.split(":",1)
                tool,image,workspace=sources[label]
                raw=ext4_member(tool,image,path,MAX_MEMBER,workspace)
                if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                    raise ValueError("ServiceManager object digest mismatch: "+key)
                total+=len(raw)
                if total>MAX_BYTES:
                    raise ValueError("ServiceManager staging budget exceeded")
                rel=guest_path(key)
                target=guest/rel.lstrip("/")
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(raw)
                target.chmod(0o555 if key in (ROOT,LINKER) else 0o444)
                staged[rel]=row["sha256"]
            (guest/"system/bin/linker").symlink_to("../../apex/com.android.runtime/bin/linker")
            cfg=zygote_config(objects,service_manager=True)
            (guest/"linkerconfig/ld.config.txt").write_text(cfg)
            args=[guest_path(LINKER),"--list",guest_path(ROOT)]
            case=run_case(str(qemu),bwrap,guest,private,"service-manager-linker-list",args,staged)
            result.update(case=case,arguments=args,config_sha256=sha(cfg.encode()),
                          synthetic_config=cfg,staged_sha256=staged,qemu_sha256=meta["qemu_sha256"])
            if sha(qemu.read_bytes())!=meta["qemu_sha256"] or sha((guest/"linkerconfig/ld.config.txt").read_bytes())!=result["config_sha256"]:
                raise ValueError("ServiceManager comparator or config changed")
            for path,digest in staged.items():
                if sha((guest/path.lstrip("/")).read_bytes())!=digest:
                    raise ValueError("ServiceManager staged file changed")
            result["missing_direct_sonames"]=sorted(set(objects[ROOT]["needed"])-
                {p.rsplit("/",1)[-1] for p in case["resolved_paths"]})
            if case["status"]=="MARKER_PASS" and not result["missing_direct_sonames"]:
                result["status"]="ORIGINAL_SERVICE_MANAGER_LINKER_LIST_ONLY"
                if os.environ.get("GALWEAR_WEAR51_SYSTEM_INPUT"):
                    from r800_wear51_sm_system import experiment
                    result["system_experiment"]=experiment(guest,private,result,closure,
                        Path(os.environ["GALWEAR_WEAR51_SYSTEM_INPUT"]),sources["system"],sources=sources)
    except ERRORS as exc:
        result.update(status="REVIEW_REQUIRED",reason=str(exc))
    return result
