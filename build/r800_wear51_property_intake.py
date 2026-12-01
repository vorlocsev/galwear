#!/usr/bin/env python3
"""Wear OS 5.1 stock init/property provenance only. No guest or host execution."""
import re
from r800_extract_ext4 import locate
from r800_framework_inventory import ext4_member, classify
from r800_wear51_selinux_intake import original_member, sha

MAX_INIT=16*1024**2
CONTEXT_NAMES={"system":"plat_property_contexts","vendor":"vendor_property_contexts",
               "product":"product_property_contexts","system_ext":"system_ext_property_contexts",
               "odm":"odm_property_contexts"}

def property_text(raw):
    """Observe bounded text grammar, not Android trie serialization or label resolution."""
    if not raw or len(raw)>4*1024**2 or b"\0" in raw:
        raise ValueError("Invalid property context text")
    rows=[]
    comments=0
    for line in raw.decode("utf-8").splitlines():
        if line.lstrip().startswith("#"):
            comments+=1
        fields=line.split("#",1)[0].split()
        if not fields:
            continue
        if len(fields)<2 or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",fields[1]):
            raise ValueError("Unrecognized property context row")
        rows.append(fields)
    if len(rows)>65536 or (not rows and not comments):
        raise ValueError("Property context row count outside budget")
    return {"entries":len(rows),"comments_only":not rows,
            "label_types":sorted({f[1].split(":")[2] for f in rows}),
            "explicit_exact_entries":sum(len(f)>2 and f[2]=="exact" for f in rows),
            "explicit_prefix_entries":sum(len(f)>2 and f[2]=="prefix" for f in rows),
            "android_parser_verified":False}

def direct_dependencies(tool,image,scratch,needed):
    """Bounded same-partition candidate inventory, not namespace resolution."""
    from r800_pixel_runtime_layout import list_directory
    if not isinstance(needed,list) or not 1<=len(needed)<=64 or len(set(needed))!=len(needed):
        raise ValueError("Invalid init direct dependency list")
    if any(not isinstance(n,str) or not re.fullmatch(r"[A-Za-z0-9_.+~@-]{1,255}[.]so",n) for n in needed):
        raise ValueError("Invalid direct dependency basename")
    directories=("/system/lib/bootstrap","/system/lib")
    listings={d:list_directory(tool,image,d) for d in directories}
    report={"status":"DIRECT_SYSTEM_CANDIDATES_ONLY","libraries":{},
            "namespace_resolution_verified":False,"recursive_closure_verified":False,
            "all_direct_regular_candidates_observed":False}
    remaining=96*1024**2
    for name in needed:
        rows={}
        for directory in directories:
            entry=listings[directory]["entries"].get(name)
            if entry is None:
                continue
            path=directory+"/"+name
            row={"entry":entry,"status":"REVIEW_REQUIRED"}
            rows[path]=row
            if entry.get("type")!="regular":
                row["reason"]="Nonregular candidate not followed"
                continue
            try:
                raw=ext4_member(tool,image,path,min(MAX_INIT,remaining),scratch)
                if raw is None:
                    raise ValueError("Missing candidate bytes")
                remaining-=len(raw)
                elf=classify(path,raw)
                row["elf"]=elf
                if elf.get("abi")!="arm" or elf.get("elf_type")!="ET_DYN" or elf.get("soname")!=name:
                    raise ValueError("Candidate ELF ABI/type/SONAME mismatch")
                row["status"]="ORIGINAL_ARM32_CANDIDATE_ONLY"
            except (OSError,ValueError,RuntimeError,KeyError) as exc:
                row["reason"]=str(exc)
        report["libraries"][name]=rows
    report["all_direct_regular_candidates_observed"]=all(
        any(r["status"]=="ORIGINAL_ARM32_CANDIDATE_ONLY" for r in rows.values())
        for rows in report["libraries"].values())
    return report

def recursive_dependencies(tool,image,scratch,selected,interp):
    """Inspect all original regular bootstrap/System providers, never pick a namespace."""
    from r800_pixel_runtime_layout import list_directory
    from r800_wear51_art_dependencies import walk, MAX_BYTES
    if interp!="/system/bin/bootstrap/linker":
        raise ValueError("Unexpected init bootstrap interpreter")
    root=selected["path"]
    if root not in ("/system/bin/init","/bin/init"):
        raise ValueError("Unexpected original init path")
    dirs=("/system/lib/bootstrap","/system/lib")
    listings={d:list_directory(tool,image,d) for d in dirs}
    if any(v.get("status")!="DIRECTORY_OBSERVED" for v in listings.values()):
        raise ValueError("Incomplete bootstrap/System directory evidence")
    linker=locate(tool,image,interp,MAX_INIT)
    if linker is None:
        raise ValueError("Original bootstrap interpreter not observed")
    def candidates(name):
        for d in dirs:
            if listings[d]["entries"].get(name,{}).get("type")=="regular":
                yield d+"/"+name
        # The Android linker itself may supply ld-android.so. Validate
        # its actual SONAME through walk; do not synthesize an alias file.
        if name=="ld-android.so":
            yield interp
    remaining=MAX_BYTES
    def load(path):
        nonlocal remaining
        if path not in (root,interp) and not any(
            path.startswith(d+"/") and "/" not in path[len(d)+1:] for d in dirs):
            raise ValueError("Unexpected recursive candidate path")
        if remaining<=0:
            raise OverflowError("Init graph byte budget exhausted")
        raw=ext4_member(tool,image,path,min(MAX_INIT,remaining),scratch)
        if raw is not None:
            remaining-=len(raw)
        return raw
    graph=walk(load,candidates,roots=(root,interp))
    # Reuse the generic walk implementation, not its ART-specific status.
    graph["status"]="INIT_BOOTSTRAP_DEPENDENCY_CANDIDATES_ONLY"
    graph.pop("art_initialized",None)
    objects=graph["objects"]
    if (objects.get(root,{}).get("sha256")!=selected["sha256"]
            or objects.get(root,{}).get("bytes")!=selected["bytes"]
            or objects.get(interp,{}).get("bytes")!=linker[1]):
        raise ValueError("Init or interpreter identity mismatch")
    unresolved=[e for e in graph["edges"] if not e["eligible_candidates"]]
    return {"status":"ORIGINAL_INIT_RECURSIVE_CANDIDATES_ONLY"
                     if not unresolved and not graph["review"] else "REVIEW_REQUIRED",
            "graph":graph,"unresolved":unresolved,
            "object_count":len(objects),"edge_count":len(graph["edges"]),
            "all_static_edges_have_candidate":not unresolved and not graph["review"],
            "namespace_resolution_verified":False,"symbol_resolution_verified":False,
            "dynamic_loads_verified":False,"android_init_started":False,
            "safe_to_flash":False}

def inspect_init(tool,image,scratch):
    result={"status":"REVIEW_REQUIRED","candidates":[],"android_init_started":False,
            "property_service_ready_verified":False,"safe_to_flash":False}
    try:
        for path in ("/system/bin/init","/bin/init"):
            found=locate(tool,image,path,MAX_INIT)
            if found is None:
                continue
            inode,size=found
            raw=ext4_member(tool,image,path,MAX_INIT,scratch)
            if raw is None or len(raw)!=size:
                raise ValueError("Original init readback mismatch")
            row={"path":path,"inode":inode,"sha256":sha(raw),"bytes":size}
            result["candidates"].append(row)
        rows=result["candidates"]
        if not rows or len({(r["inode"],r["sha256"]) for r in rows})!=1:
            raise ValueError("Missing or ambiguous stock init")
        selected=rows[0]
        raw=ext4_member(tool,image,selected["path"],MAX_INIT,scratch)
        if raw is None or sha(raw)!=selected["sha256"]:
            raise ValueError("Original init identity changed")
        elf=classify(selected["path"],raw)
        from r800_wear51_sm_system import elf_interpreter
        interp=elf_interpreter(raw)
        result.update(elf=elf,pt_interp=interp,selected=selected)
        if elf.get("abi") not in ("arm","aarch64","arm64") or elf.get("elf_type")!="ET_DYN":
            raise ValueError("Unexpected original init ELF ABI/type")
        result["status"]="ORIGINAL_INIT_ELF_STATIC_ONLY"
        try:
            result["direct_dependencies"]=direct_dependencies(tool,image,scratch,elf["needed"])
        except (OSError,ValueError,RuntimeError,KeyError) as exc:
            result["direct_dependencies"]={"status":"REVIEW_REQUIRED","reason":str(exc),
                                           "namespace_resolution_verified":False}
        try:
            result["recursive_dependencies"]=recursive_dependencies(tool,image,scratch,selected,interp)
        except (OSError,ValueError,RuntimeError,KeyError,OverflowError) as exc:
            result["recursive_dependencies"]={"status":"REVIEW_REQUIRED","reason":str(exc),
                                               "namespace_resolution_verified":False}
    except (OSError,ValueError,RuntimeError,KeyError) as exc:
        result["reason"]=str(exc)
    return result

def summarize(policy,init,source,factory):
    report={"status":"REVIEW_REQUIRED","source_sha":source,"factory_sha256":factory,
            "init":init,"property_contexts":{},"android_init_started":False,
            "property_area_initialized":False,"property_service_ready_verified":False,
            "android_property_parser_verified":False,"safe_to_flash":False}
    try:
        if policy.get("source_sha")!=source or policy.get("factory_sha256")!=factory:
            raise ValueError("Policy provenance mismatch")
        parts=policy["partitions"]
        for part,name in CONTEXT_NAMES.items():
            present=[r for k,r in parts.items() if re.sub(r"_[ab]$","",k)==part]
            if not present and part=="odm":
                continue
            if len(present)!=1:
                raise ValueError("Missing or ambiguous property partition: "+part)
            try:
                path,row=original_member(parts,part,name)
                parsed=row.get("property_text")
                if not parsed or type(parsed.get("entries")) is not int or parsed["entries"]<0:
                    raise ValueError("Property text not observed")
                if parsed["entries"]==0 and (part=="system" or parsed.get("comments_only") is not True):
                    raise ValueError("Empty mandatory platform or unverified comment-only context")
                report["property_contexts"][part]={"path":path,"sha256":row["sha256"],
                     "bytes":row["bytes"],"text":parsed}
            except (ValueError,KeyError) as exc:
                report["property_contexts"][part]={"status":"REVIEW_REQUIRED","reason":str(exc)}
        if init.get("status")!="ORIGINAL_INIT_ELF_STATIC_ONLY":
            raise ValueError("Original init ELF requires review")
        if any("text" not in r for r in report["property_contexts"].values()):
            raise ValueError("Split property context inventory incomplete")
        if policy.get("precompiled_binding",{}).get("partition_ids_matched") is not True:
            raise ValueError("Original policy partition binding not established")
        report["active_property_context_entries"]=sum(r["text"]["entries"] for r in report["property_contexts"].values())
        report["comment_only_partitions"]=sorted(k for k,r in report["property_contexts"].items()
                                                if r["text"].get("comments_only") is True)
        report["status"]="ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY"
    except (ValueError,KeyError,TypeError) as exc:
        report["reason"]=str(exc)
    return report
