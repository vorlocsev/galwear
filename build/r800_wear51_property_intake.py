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

INIT_LINKER="/system/bin/bootstrap/linker"
INIT_PATH="/system/bin/init"

def evaluate_init_linker(rc,out,err,records,timeout,capped,staged):
    combined=out+"\n"+err+"\n"+"\n".join(r["message"] for r in records)
    resolved=re.findall(r"(?m)^\s*(\S+)\s+=>\s+(/\S+)\s+\(",out)
    paths={p for _,p in resolved}
    valid=(rc==0 and bool(resolved) and paths<=set(staged)
           and all(p.rsplit("/",1)[-1]==name or
                   (name=="ld-android.so" and p==INIT_LINKER) for name,p in resolved)
           and not timeout and not capped
           and not re.search(r"CANNOT LINK EXECUTABLE|cannot locate symbol|uncaught target signal|fatal signal|=>\s*not found",combined,re.I))
    return ("MARKER_PASS" if valid else "REVIEW_REQUIRED"),valid,sorted(paths)

def audit_init_linker_closure(graph, resolved_paths):
    """Compare actual --list providers with the reachable DT_NEEDED graph.

    A missing ld-android.so row is reported separately: the interpreter may
    supply it implicitly, but --list alone cannot prove that binding.
    """
    objects=graph["objects"]
    if graph["roots"]!=[INIT_PATH,INIT_LINKER] or graph["review"]:
        raise ValueError("Unexpected original init graph")
    if len(set(resolved_paths))!=len(resolved_paths):
        raise ValueError("Duplicate resolved init library path")
    providers={}
    for path in resolved_paths:
        if path not in objects or path==INIT_PATH:
            raise ValueError("Unstaged init library provider")
        row=objects[path]
        name=row["soname"]
        if row["abi"]!="arm" or not name or name in providers:
            raise ValueError("Invalid or ambiguous runtime SONAME")
        providers[name]=path
    edges={}
    for edge in graph["edges"]:
        if edge["kind"]!="DT_NEEDED":
            continue
        key=(edge["consumer"],edge["needed"])
        if key in edges:
            raise ValueError("Duplicate DT_NEEDED edge")
        edges[key]=edge
    pending=[INIT_PATH,INIT_LINKER]
    visited=set()
    missing=set()
    implicit=set()
    verified=0
    while pending:
        consumer=pending.pop()
        if consumer in visited:
            continue
        visited.add(consumer)
        for name in objects[consumer]["needed"]:
            edge=edges[(consumer,name)]
            path=providers.get(name)
            if path is None:
                if (name=="ld-android.so" and
                        objects[INIT_LINKER]["soname"]==name and
                        INIT_LINKER in edge["eligible_candidates"] and
                        edge["candidate_sha256"].get(INIT_LINKER)==objects[INIT_LINKER]["sha256"]):
                    implicit.add(name)
                else:
                    missing.add(name)
                continue
            if (path not in edge["eligible_candidates"] or
                    edge["candidate_sha256"].get(path)!=objects[path]["sha256"]):
                raise ValueError("Runtime provider is not an eligible original graph candidate")
            verified+=1
            pending.append(path)
    extra=sorted(set(resolved_paths)-visited)
    valid=not missing and not extra
    return {"status":"ORIGINAL_INIT_EXPLICIT_TRANSITIVE_LIST_ONLY" if valid else "REVIEW_REQUIRED",
            "explicit_transitive_list_verified":valid,
            "observed_provider_count":len(providers),"verified_needed_edges":verified,
            "missing_explicit_sonames":sorted(missing),"unreported_interpreter_sonames":sorted(implicit),
            "unreachable_reported_paths":extra,
            "namespace_resolution_verified":False,"symbol_resolution_verified":False,
            "android_init_started":False,"property_service_ready_verified":False,
            "safe_to_flash":False}


def inspect_init_missing_library(case,name,consumers):
    """Recognize the direct bootstrap linker rejection for a known graph edge."""
    consumers=set(consumers)
    if not consumers:
        return False
    # In explicit linker --list mode the donor identifies the linker itself,
    # not the target init binary, as the failing executable.
    expected=re.compile(r'CANNOT LINK EXECUTABLE "'+re.escape(INIT_LINKER)+
        r'": library "'+re.escape(name)+r'" not found: needed by (\S+) in namespace \(default\)')
    messages=[line for line in (case["stdout_tail"]+"\n"+case["stderr_tail"]).splitlines()
              if "CANNOT LINK EXECUTABLE" in line]
    messages.extend(row["message"] for row in case["logdw_records"]
                    if "CANNOT LINK EXECUTABLE" in row["message"])
    combined=case["stdout_tail"]+"\n"+case["stderr_tail"]+"\n"+"\n".join(
        row["message"] for row in case["logdw_records"])
    matches=[expected.fullmatch(message) for message in messages]
    return (case["status"]=="REVIEW_REQUIRED" and case["marker_observed"] is False
            and case["exit_code"]==1 and case["timeout"] is False and case["output_capped"] is False
            and case["resolved_paths"]==[] and bool(matches)
            and all(match is not None and match.group(1) in consumers for match in matches)
            and len(set(messages))==1
            and not re.search(r"uncaught target signal|fatal signal|SIGSEGV|SIGABRT",combined,re.I))


def init_linker_controls(run_case,qemu,bwrap,guest,private,args,staged,graph,baseline):
    """Exercise exact original linker with one original candidate omitted per run.

    Never execute init main. Only alter the disposable staging tree, not the
    donor image. Restore the original candidate after each independent control.
    """
    stub="/system/lib/ld-android.so"
    transitive="/system/lib/libz.so"
    objects=graph["objects"]
    if (stub not in staged or transitive not in staged or
            stub in baseline["resolved_paths"] or transitive not in baseline["resolved_paths"] or
            "libz.so" in objects[INIT_PATH]["needed"]):
        raise ValueError("Unexpected original linker control baseline")
    z_edges=[e for e in graph["edges"] if e["kind"]=="DT_NEEDED" and e["needed"]=="libz.so"]
    ld_edges=[e for e in graph["edges"] if e["kind"]=="DT_NEEDED" and e["needed"]=="ld-android.so"]
    if (not z_edges or any(e["eligible_candidates"]!=[transitive] for e in z_edges) or
            not ld_edges or any(set(e["eligible_candidates"])!={stub,INIT_LINKER} for e in ld_edges)):
        raise ValueError("Unexpected control candidate graph")
    def invoke(label,omitted=None):
        output=private/label
        output.mkdir()
        remaining=dict(staged)
        if omitted is None:
            return run_case(qemu,bwrap,guest,output,"init-bootstrap-linker-list",args,remaining)
        target=guest/omitted.lstrip("/")
        saved=output/"withheld-original"
        if target.is_symlink() or sha(target.read_bytes())!=remaining.pop(omitted):
            raise ValueError("Control candidate identity mismatch")
        target.rename(saved)
        try:
            if target.exists():
                raise ValueError("Control candidate still present")
            return run_case(qemu,bwrap,guest,output,"init-bootstrap-linker-list",args,remaining)
        finally:
            saved.rename(target)
    def matches(case):
        return (case["status"]=="MARKER_PASS" and case["exit_code"]==0 and
                case["timeout"] is False and case["output_capped"] is False and
                case["marker_observed"] is True and
                case["resolved_paths"]==baseline["resolved_paths"] and
                audit_init_linker_closure(graph,case["resolved_paths"])["explicit_transitive_list_verified"])
    no_stub=invoke("without-ld-android-stub",stub)
    no_z=invoke("without-transitive-libz",transitive)
    restored=invoke("restored-original-inputs")
    unchanged=all(sha((guest/path.lstrip("/")).read_bytes())==digest for path,digest in staged.items())
    stub_ok=matches(no_stub)
    reject_ok=inspect_init_missing_library(no_z,"libz.so",[e["consumer"] for e in z_edges])
    restore_ok=matches(restored)
    valid=stub_ok and reject_ok and restore_ok and unchanged
    return {"status":"ORIGINAL_INIT_LINKER_OMISSION_CONTROLS_ONLY" if valid else "REVIEW_REQUIRED",
            "unused_ld_android_file_omission_verified":stub_ok,
            "missing_transitive_library_rejection_verified":reject_ok,
            "restored_linker_list_verified":restore_ok,"staged_hashes_unchanged":unchanged,
            "without_ld_android_file":no_stub,"without_libz":no_z,"restored":restored,
            "interpreter_symbol_binding_verified":False,"android_init_started":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


def init_linker_probe(tool,image,scratch,observation,qemu_compare):
    """Fixed --list invocation only; never request Android init main or constructors."""
    import os
    import json
    from pathlib import Path
    import shutil
    import subprocess
    import tempfile
    from r800_wear51_art_probe import run_case
    from r800_wear51_art_dependencies import MAX_OBJECTS, MAX_BYTES
    result={"status":"REVIEW_REQUIRED","android_init_started":False,
            "property_service_ready_verified":False,"namespace_resolution_verified":False,
            "synthetic_namespace":True,"safe_to_flash":False}
    try:
        closure=observation["recursive_dependencies"]
        if os.geteuid()==0 or closure["status"]!="ORIGINAL_INIT_RECURSIVE_CANDIDATES_ONLY":
            raise ValueError("Non-root runner and complete static candidates required")
        graph=closure["graph"]
        objects=graph["objects"]
        if (graph["roots"]!=[INIT_PATH,INIT_LINKER] or graph["review"] or closure["unresolved"]
                or not {INIT_PATH,INIT_LINKER}<=objects.keys() or len(objects)>MAX_OBJECTS):
            raise ValueError("Incomplete original init graph")
        work=Path(qemu_compare)
        qemu=work/"extracted/usr/bin/qemu-arm-static"
        meta=json.loads((work/"comparator.json").read_text())
        if (qemu.is_symlink() or not qemu.is_file() or sha(qemu.read_bytes())!=meta["qemu_sha256"]
                or meta["host_install_performed"] is not False):
            raise ValueError("QEMU comparator provenance mismatch")
        if (subprocess.check_output([str(qemu),"--version"],text=True,timeout=10).splitlines()[0]!=meta["qemu_version"]
                or not meta["qemu_version"].startswith("qemu-arm version 8.2.2")):
            raise ValueError("Unexpected QEMU comparator version")
        bwrap=shutil.which("bwrap")
        if not bwrap:
            raise ValueError("Sandbox unavailable")
        with tempfile.TemporaryDirectory(prefix="wear51-init-link-",dir=scratch) as tmp:
            private=Path(tmp)
            guest=private/"guest"
            for path in ("system/bin/bootstrap","system/lib/bootstrap","dev","proc","tmp","data","linkerconfig"):
                (guest/path).mkdir(parents=True,exist_ok=True)
            (guest/"qemu").touch()
            staged={}
            total=0
            for path,row in sorted(objects.items()):
                if path not in (INIT_PATH,INIT_LINKER) and not re.fullmatch(
                        r"/system/lib/(?:bootstrap/)?[A-Za-z0-9_.+~@-]+[.]so",path):
                    raise ValueError("Unexpected init graph path")
                raw=ext4_member(tool,image,path,MAX_INIT,scratch)
                if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                    raise ValueError("Init staged object identity mismatch: "+path)
                total+=len(raw)
                if total>MAX_BYTES:
                    raise ValueError("Init staging budget exceeded")
                target=guest/path.lstrip("/")
                with target.open("xb") as stream:
                    stream.write(raw)
                target.chmod(0o555 if path in (INIT_PATH,INIT_LINKER) else 0o444)
                staged[path]=row["sha256"]
            cfg=("dir.system = /system/bin\n[system]\n"
                 "namespace.default.isolated = true\n"
                 "namespace.default.search.paths = /system/lib/bootstrap:/system/lib\n"
                 "namespace.default.permitted.paths = /system/lib:/system/bin/bootstrap\n")
            config=guest/"linkerconfig/ld.config.txt"
            config.write_text(cfg)
            args=[INIT_LINKER,"--list",INIT_PATH]
            case=run_case(str(qemu),bwrap,guest,private,"init-bootstrap-linker-list",args,staged)
            result.update(case=case,arguments=args,staged_sha256=staged,
                          config_sha256=sha(cfg.encode()),synthetic_config=cfg,
                          qemu_sha256=meta["qemu_sha256"])
            if sha(qemu.read_bytes())!=meta["qemu_sha256"] or sha(config.read_bytes())!=result["config_sha256"]:
                raise ValueError("Init comparator or configuration changed")
            for path,digest in staged.items():
                if sha((guest/path.lstrip("/")).read_bytes())!=digest:
                    raise ValueError("Init staged file changed")
            resolved=set(case["resolved_paths"])
            names={objects[path]["soname"] for path in resolved}
            result["missing_direct_sonames"]=sorted(set(objects[INIT_PATH]["needed"])-names)
            result["ld_android_reported_paths"]=sorted(p for p in resolved if objects[p]["soname"]=="ld-android.so")
            if case["status"]=="MARKER_PASS" and not result["missing_direct_sonames"]:
                result["diagnostic_direct_resolution_observed"]=True
                result["transitive_list_audit"]=audit_init_linker_closure(graph,case["resolved_paths"])
                if result["transitive_list_audit"]["explicit_transitive_list_verified"]:
                    result["omission_controls"]=init_linker_controls(run_case,str(qemu),bwrap,guest,private,args,staged,graph,case)
                    if (result["omission_controls"]["status"]=="ORIGINAL_INIT_LINKER_OMISSION_CONTROLS_ONLY" and
                            sha(qemu.read_bytes())==meta["qemu_sha256"] and
                            sha(config.read_bytes())==result["config_sha256"]):
                        result["status"]="ORIGINAL_INIT_BOOTSTRAP_LINKER_LIST_ONLY"
    except (OSError,ValueError,RuntimeError,KeyError,OverflowError,subprocess.SubprocessError) as exc:
        result.update(status="REVIEW_REQUIRED",reason=str(exc))
    return result

PROPERTY_AREA_APIS=("__system_property_area_init","__system_property_add",
                    "__system_property_update","__system_property_find",
                    "__system_property_read_callback","__system_property_wait")

def property_symbol_contract(init,libc):
    """Report actual dynamic imports/exports, not runtime symbol binding."""
    if init.get("abi")!="arm" or libc.get("abi")!="arm" or libc.get("soname")!="libc.so":
        raise ValueError("Expected original ARM32 init and bootstrap libc")
    exports={r["name"] for r in libc["symbol_exports"]}
    imports={r["name"] for r in init["symbol_imports"]}
    found=sorted(set(PROPERTY_AREA_APIS)&exports)
    return {"status":"ORIGINAL_PROPERTY_API_SYMBOLS_STATIC_ONLY",
            "required_exports":list(PROPERTY_AREA_APIS),"observed_exports":found,
            "missing_exports":sorted(set(PROPERTY_AREA_APIS)-exports),
            "init_property_imports":sorted(n for n in imports if n.startswith("__system_property_")),
            "all_required_exports_observed":set(PROPERTY_AREA_APIS)<=exports,
            "symbol_binding_verified":False,"property_area_initialized":False,
            "property_service_ready_verified":False,"safe_to_flash":False}

def inspect_property_symbols(tool,image,scratch,observation):
    from r800_android_linker_audit import inspect
    objects=observation["recursive_dependencies"]["graph"]["objects"]
    paths=(INIT_PATH,"/system/lib/bootstrap/libc.so")
    infos=[]
    hashes={}
    for path in paths:
        row=objects[path]
        raw=ext4_member(tool,image,path,MAX_INIT,scratch)
        if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
            raise ValueError("Property API input identity mismatch: "+path)
        infos.append(inspect(raw))
        hashes[path]=sha(raw)
    report=property_symbol_contract(*infos)
    report["input_sha256"]=hashes
    return report

FILE_CONTEXT_NAMES={"system":"plat_file_contexts","vendor":"vendor_file_contexts",
                    "product":"product_file_contexts","system_ext":"system_ext_file_contexts",
                    "odm":"odm_file_contexts"}


def file_context_member(record,part):
    """Include genuinely empty original regular files without inventing contents."""
    name=FILE_CONTEXT_NAMES[part]
    found=[]
    if record["status"]!="ORIGINAL_PARTITION_POLICY_METADATA_ONLY":
        raise ValueError("Unverified file contexts partition")
    for base,row in record["roots"].items():
        if base not in ("/etc/selinux","/"+part+"/etc/selinux"):
            continue
        path=base+"/"+name
        m=row["members"].get(path)
        if m is None:
            continue
        e=m["entry"]
        size=m["bytes"]
        if (type(size) is not int or not 0<=size<=4*1024**2 or
                e["type"]!="regular" or e["bytes"]!=size or type(e["inode"]) is not int or e["inode"]<=0 or
                not re.fullmatch(r"[a-f0-9]{64}",m["sha256"]) or
                m["status"]!=("ORIGINAL_METADATA_ONLY" if size else "ORIGINAL_EMPTY_TEXT_ONLY") or
                (not size and (part=="system" or m["sha256"]!=sha(b"")))):
            raise ValueError("Invalid original file contexts member: "+path)
        found.append((path,m))
    if not found or len({(m["entry"]["inode"],m["sha256"],m["bytes"]) for _,m in found})!=1:
        raise ValueError("Missing or ambiguous original file contexts: "+part)
    return found[0]


def stage_property_context(image,pin,record,root):
    """Read only one exact original context file and stage it privately."""
    from pathlib import Path
    import shutil
    import tempfile
    from r800_extract_ext4 import snapshot_image
    from r800_donor_preflight import digest
    part=re.sub(r"_[ab]$","",record["partition"])
    if part not in CONTEXT_NAMES:
        raise ValueError("Unexpected property partition")
    if record["image_sha256"]!=pin:
        raise ValueError("Property partition identity mismatch")
    name=CONTEXT_NAMES[part]
    path,row=original_member({record["partition"]:record},part,name)
    tool=shutil.which("debugfs")
    if not tool:
        raise ValueError("debugfs unavailable")
    root=Path(root)
    with tempfile.TemporaryDirectory(prefix="wear51-property-read-",dir=root) as tmp:
        work=Path(tmp)
        private=work/"partition.img"
        snapshot_image(image,private,pin)
        raw=ext4_member(tool,private,path,4*1024**2,work)
        if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"] or property_text(raw)!=row["property_text"]:
            raise ValueError("Original property context readback mismatch")
        import subprocess
        fpath,frow=file_context_member(record,part)
        if frow["bytes"]:
            file_raw=ext4_member(tool,private,fpath,4*1024**2,work)
        else:
            dest=work/"empty-context"
            subprocess.run([tool,"-R","dump <%d> %s"%(frow["entry"]["inode"],dest.name),str(private.resolve())],
                           cwd=work,check=True,capture_output=True,timeout=15)
            file_raw=dest.read_bytes()
        if (file_raw is None or len(file_raw)!=frow["bytes"] or sha(file_raw)!=frow["sha256"] or b"\0" in file_raw):
            raise ValueError("Original file contexts readback mismatch")
        file_raw.decode("utf-8")
        from r800_wear51_sm_labeled_image import read_original_xattr
        import stat
        try:
            context,label=read_original_xattr(tool,private,fpath,stat.S_IFREG,work)
            file_label={"status":"ORIGINAL_FILE_CONTEXT_INODE_LABEL_OBSERVED","context":context,"xattr_sha256":sha(label)}
        except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
            file_label={"status":"ORIGINAL_FILE_CONTEXT_LABEL_REVIEW","reason":str(exc)[:240]}
        if digest(private,4*1024**3)["sha256"]!=pin or digest(image,4*1024**3)["sha256"]!=pin:
            raise ValueError("Property partition changed")
        target=root/FILE_CONTEXT_NAMES[part]
        with target.open("xb") as out:
            out.write(file_raw)
        target.chmod(0o400)
        target=root/name
        with target.open("xb") as out:
            out.write(raw)
        target.chmod(0o400)
    return {"partition":part,"source_path":fpath,"image_sha256":pin,"sha256":frow["sha256"],
            "bytes":frow["bytes"],**file_label,"safe_to_flash":False}

PROPERTY_DEVICE_FILE_RULES=tuple(("init","device","file",perm) for perm in
    ("create","getattr","open","write","relabelfrom"))+(
    ("init","init","process","setfscreate"),
    ("init","properties_device","dir","add_name"),
    ("init","property_info","file","relabelto"),
    ("init","property_info","file","open"),
    ("init","property_info","file","read"),
)

PROPERTY_STORAGE_CREATE_RULES=(
    ("init","init","process","setfscreate"),
    ("init","device","dir","add_name"),
    ("init","properties_device","dir","create"),
    ("init","properties_device","dir","search"),
    ("init","properties_device","dir","write"),
    ("init","properties_device","dir","add_name"),
    ("init","property_info","file","create"),
    ("init","property_info","file","open"),
    ("init","property_info","file","write"),
    ("init","property_info","file","read"),
    ("init","properties_device","file","create"),
    ("init","properties_device","file","write"),
    ("init","properties_device","file","relabelfrom"),
    ("init","property_info","file","relabelto"),
)

PROPERTY_RULES=(
    ("init","property_data_file","dir","search"),
    ("init","property_data_file","dir","write"),
    ("init","property_data_file","dir","add_name"),
    ("init","property_data_file","file","create"),
    ("init","property_data_file","file","write"),
    ("init","property_type","file","create"),
    ("init","property_type","file","write"),
    ("init","property_type","file","map"),
    ("init","property_socket","sock_file","create"),
    ("shell","property_socket","sock_file","write"),
    ("shell","init","unix_stream_socket","connectto"),
    ("shell","shell_prop","property_service","set"),
    ("shell","debug_prop","property_service","set"),
)

# Observations only: do not infer a runtime grant from a static allow rule.
PROPERTY_WRITER_LABEL_RULES=(
    ("init","device","file","relabelfrom"),
    ("init","properties_device","file","relabelfrom"),
)+tuple(("init",target,"file",perm) for target in ("properties_serial","debug_prop")
         for perm in ("create","getattr","open","read","write","map","relabelto","unlink"))

def property_policy_preflight(inventory,report,root,policy_root,tool=None):
    """Bind staged context bytes to the donor and observe original policy rules."""
    from pathlib import Path
    import shutil
    import subprocess
    import tempfile
    from r800_wear51_policy_boot import verified_blob, unconditional_allow
    from r800_donor_preflight import digest
    result={"status":"REVIEW_REQUIRED","context_sha256":{},"rules":[],
            "property_area_initialized":False,"property_service_ready_verified":False,
            "runtime_permissions_verified":False,"safe_to_flash":False}
    try:
        if report["status"]!="ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY":
            raise ValueError("Complete original split context inventory required")
        if any(report[k]!=inventory[k] for k in ("source_sha","factory_sha256")):
            raise ValueError("Property inventory source mismatch")
        root=Path(root)
        for part,row in sorted(report["property_contexts"].items()):
            path=root/CONTEXT_NAMES[part]
            if path.is_symlink() or not path.is_file() or path.stat().st_size!=row["bytes"]:
                raise ValueError("Staged property context unavailable: "+part)
            raw=path.read_bytes()
            if sha(raw)!=row["sha256"] or property_text(raw)!=row["text"]:
                raise ValueError("Staged property context changed: "+part)
            result["context_sha256"][part]=sha(raw)
        policy=verified_blob(inventory,policy_root)
        result["policy_sha256"]=sha(policy)
        tool=Path(tool or shutil.which("sesearch") or "").resolve(strict=True)
        if not tool.is_file():
            raise ValueError("sesearch unavailable")
        tool_sha=digest(tool,64*1024**2)["sha256"]
        result["sesearch_sha256"]=tool_sha
        with tempfile.TemporaryDirectory(prefix="wear51-property-policy-",dir=root) as tmp:
            binary=Path(tmp)/"policy"
            binary.write_bytes(policy)
            for source,target,klass,perm in dict.fromkeys(PROPERTY_RULES+PROPERTY_STORAGE_CREATE_RULES+PROPERTY_DEVICE_FILE_RULES+PROPERTY_WRITER_LABEL_RULES):
                proc=subprocess.run([str(tool),"--allow","-s",source,"-t",target,
                    "-c",klass,"-p",perm,str(binary)],capture_output=True,text=True,timeout=30,check=True)
                if len(proc.stdout)>1024*1024:
                    raise ValueError("Property rule query exceeds budget")
                matches=unconditional_allow(proc.stdout.splitlines(),klass,perm)
                result["rules"].append({"source":source,"target":target,"class":klass,
                    "permission":perm,"unconditional_rule_observed":bool(matches),
                    "matching_rules":matches[:20]})
            if binary.read_bytes()!=policy or verified_blob(inventory,policy_root)!=policy or digest(tool,64*1024**2)["sha256"]!=tool_sha:
                raise ValueError("Property policy query inputs changed")
        result["storage_create_missing_rules"]=[
            [r["source"],r["target"],r["class"],r["permission"]] for r in result["rules"]
            if (r["source"],r["target"],r["class"],r["permission"]) in PROPERTY_STORAGE_CREATE_RULES
            and not r["unconditional_rule_observed"]]
        result["device_file_missing_rules"]=[
            [r["source"],r["target"],r["class"],r["permission"]] for r in result["rules"]
            if (r["source"],r["target"],r["class"],r["permission"]) in PROPERTY_DEVICE_FILE_RULES
            and not r["unconditional_rule_observed"]]
        result["writer_label_missing_rules"]=[
            [r["source"],r["target"],r["class"],r["permission"]] for r in result["rules"]
            if (r["source"],r["target"],r["class"],r["permission"]) in PROPERTY_WRITER_LABEL_RULES
            and not r["unconditional_rule_observed"]]
        result["status"]="ORIGINAL_PROPERTY_POLICY_RULES_OBSERVED_ONLY"
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result

def probe_policy_rules(lookup):
    """Exact resolved property type; no generic attribute match is enough."""
    if lookup.get("name")!="debug.galwear.property_probe" or lookup.get("type")!="string":
        raise ValueError("Diagnostic property requires a string type")
    match=re.fullmatch(r"u:object_r:([A-Za-z0-9_]+):s0",lookup.get("context",""))
    if not match:
        raise ValueError("Invalid diagnostic property context")
    target=match[1]
    return (("init","init","process","setfscreate"),)+tuple(
        ("init",target,"file",perm) for perm in ("create","getattr","open","read","write","map")
    )+tuple(("shell",target,"file",perm) for perm in ("getattr","open","read","map"))

def property_probe_policy(inventory,report,root,policy_root,tool=None):
    """Static rules for the serialized diagnostic property's concrete target."""
    from pathlib import Path
    import shutil
    import subprocess
    import tempfile
    from r800_wear51_policy_boot import verified_blob, unconditional_allow
    from r800_donor_preflight import digest
    result={"status":"REVIEW_REQUIRED","rules":[],"missing_rules":[],
            "runtime_permissions_verified":False,"property_area_initialized":False,
            "safe_to_flash":False}
    try:
        info=report["property_info"]
        if (info["status"]!="AOSP15_PROPERTY_INFO_SERIALIZED_ONLY" or
                report["source_sha"]!=inventory["source_sha"] or
                report["factory_sha256"]!=inventory["factory_sha256"]):
            raise ValueError("Original serialized property evidence required")
        root=Path(root)
        file=root/"property_info"
        if file.is_symlink() or not file.is_file() or not 24<=file.stat().st_size<=4*1024*1024:
            raise ValueError("Invalid staged property_info")
        blob=file.read_bytes()
        if sha(blob)!=info["property_info_sha256"] or len(blob)!=info["property_info_bytes"]:
            raise ValueError("Serialized property identity mismatch")
        rules=probe_policy_rules(info["probe_lookup"])
        policy=verified_blob(inventory,policy_root)
        if sha(policy)!=report["property_policy_preflight"]["policy_sha256"]:
            raise ValueError("Original property policy changed")
        tool=Path(tool or shutil.which("sesearch") or "").resolve(strict=True)
        if not tool.is_file():
            raise ValueError("sesearch unavailable")
        tool_sha=digest(tool,64*1024**2)["sha256"]
        result.update(probe_lookup=info["probe_lookup"],property_info_sha256=sha(blob),
                      policy_sha256=sha(policy),sesearch_sha256=tool_sha)
        with tempfile.TemporaryDirectory(prefix="wear51-probe-policy-",dir=root) as tmp:
            binary=Path(tmp)/"policy"
            binary.write_bytes(policy)
            for source,target,klass,perm in rules:
                proc=subprocess.run([str(tool),"--allow","-s",source,"-t",target,
                    "-c",klass,"-p",perm,str(binary)],capture_output=True,text=True,timeout=30,check=True)
                if len(proc.stdout)>1024*1024:
                    raise ValueError("Property rule query exceeds budget")
                matches=unconditional_allow(proc.stdout.splitlines(),klass,perm)
                result["rules"].append({"source":source,"target":target,"class":klass,
                    "permission":perm,"unconditional_rule_observed":bool(matches),
                    "matching_rules":matches[:20]})
                if not matches:
                    result["missing_rules"].append([source,target,klass,perm])
            if binary.read_bytes()!=policy or verified_blob(inventory,policy_root)!=policy or digest(tool,64*1024**2)["sha256"]!=tool_sha or file.read_bytes()!=blob:
                raise ValueError("Property probe policy inputs changed")
        result["status"]="ORIGINAL_PROPERTY_PROBE_POLICY_RULES_OBSERVED_ONLY"
        result["all_selected_rules_observed"]=not result["missing_rules"]
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result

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
        try:
            result["property_api_symbols"]=inspect_property_symbols(tool,image,scratch,result)
        except (OSError,ValueError,RuntimeError,KeyError) as exc:
            result["property_api_symbols"]={"status":"REVIEW_REQUIRED","reason":str(exc)}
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
