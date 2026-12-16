#!/usr/bin/env python3
"""Read-only inventory of first early-init dependencies; no APEX activation."""
import re
import stat
from pathlib import Path

from r800_framework_inventory import ext4_member
from r800_android_linker_audit import inspect as inspect_elf
from r800_extract_ext4 import command
from r800_pixel_runtime_layout import list_directory
from r800_wear51_boot_script import lexical_hints,MAX_RC,BOOT_RC,inspect_zygote_candidate_inode
from r800_wear51_sm_labeled_image import sha,read_original_xattr

SERVICES={"apexd-bootstrap","apexd","ueventd","apexd-snapshotde"}
BINARIES=("apexd","linkerconfig","ueventd")
RC_DIRS=("/system/etc/init","/system/etc/init/hw","/etc/init","/etc/init/hw")
MAX_BINARY=32*1024*1024


def bootstrap_service_definition(raw):
    """Capture a single original lexical service stanza, not service registration."""
    if not 0<len(raw)<=MAX_RC or b"\0" in raw:
        raise ValueError("Invalid original apexd RC")
    rows=[]
    active=False
    for line in raw.decode("utf-8").splitlines():
        content=line.strip()
        if not content or content.startswith("#"):
            continue
        if not line[0].isspace():
            if active:
                break
            fields=content.split()
            if fields[:2]==["service","apexd-bootstrap"]:
                if len(fields)<3 or fields[2]!="/system/bin/apexd":
                    raise ValueError("Unexpected original bootstrap service executable")
                active=True
                rows.append(content)
        elif active:
            rows.append(content)
    if not rows or len(rows)>64 or any(len(line)>1024 for line in rows):
        raise ValueError("Missing or oversized original bootstrap service stanza")
    return {"status":"ORIGINAL_APEXD_BOOTSTRAP_LEXICAL_STANZA_ONLY",
            "declaration":rows[0],"options":rows[1:],"service_registered":False}


def inspect_original_interpreter(tool,image,scratch,raw):
    from r800_wear51_sm_system import elf_interpreter
    path=elf_interpreter(raw)
    if path not in ("/system/bin/bootstrap/linker","/system/bin/linker",
                    "/apex/com.android.runtime/bin/linker","/bin/linker"):
        return {"path":path,"status":"UNREVIEWED_INTERPRETER_PATH","runtime_mapping_verified":False}
    parent="/"
    for component in path.strip("/").split("/")[:-1]:
        parent=parent.rstrip("/")+"/"+component
        if exact_inode(tool,image,parent).get("type")!="directory":
            return {"path":path,"status":"PARENT_NOT_DIRECT_DIRECTORY","runtime_mapping_verified":False}
    row=exact_inode(tool,image,path)
    if row.get("type")=="regular":
        data=ext4_member(tool,image,path,MAX_BINARY,scratch)
        if data is None or len(data)!=row["bytes"]:
            raise ValueError("Original interpreter member changed")
        context,label=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
        elf=inspect_elf(data)
        row.update(sha256=sha(data),context=context,xattr_sha256=sha(label),
                   abi=elf["abi"],soname=elf["soname"],elf_type=elf["elf_type"])
    elif row.get("type")=="symlink":
        row.update(inspect_zygote_candidate_inode(tool,image,path))
    return {"path":path,"status":"ORIGINAL_SYSTEM_INTERPRETER_INODE_OBSERVATION_ONLY",
            "inode":row,"runtime_mapping_verified":False}


def service_candidates(raw):
    return [r for r in lexical_hints(raw)["literal_service_executable_candidates"]
            if r["name"] in SERVICES]


def exact_inode(tool,image,path):
    """Stat only a fixed path; never enumerate unrelated executable names."""
    result=command(tool,image,"stat "+path)
    if "File not found" in result.stderr and not result.stdout.strip():
        return {"status":"ABSENT_AT_SELECTED_PATH"}
    meta=re.search(r"Inode:\s+([1-9][0-9]*)\s+Type:\s+(\w+)",result.stdout)
    size=re.search(r"\bSize:\s+([0-9]+)",result.stdout)
    if not meta or not size:
        raise ValueError("Unrecognized original inode: "+path)
    return {"status":"EXACT_INODE_OBSERVED","inode":int(meta[1]),
            "type":meta[2],"bytes":int(size[1])}


def inspect_apexd_direct_candidates(tool,image,needed):
    """Fixed-path inode observations, not namespace resolution or ELF closure."""
    if (not isinstance(needed,list) or not 1<=len(needed)<=64 or
            any(not isinstance(n,str) or not re.fullmatch(r"[A-Za-z0-9_+.-]+\.so",n)
                or len(n)>255 for n in needed) or len(set(needed))!=len(needed)):
        raise ValueError("Invalid apexd DT_NEEDED inventory")
    roots=("/system/lib","/lib","/system/lib/bootstrap","/lib/bootstrap")
    parents={}
    for root in roots:
        if root.endswith("/bootstrap") and parents[root.rsplit("/",1)[0]]!="DIRECTORY_OBSERVED":
            parents[root]="PARENT_NOT_DIRECT_DIRECTORY"
            continue
        inode=exact_inode(tool,image,root)
        parents[root]=("DIRECTORY_OBSERVED" if inode.get("type")=="directory"
                       else "NOT_DIRECTORY" if inode["status"]=="EXACT_INODE_OBSERVED"
                       else inode["status"])
    rows={}
    for name in sorted(needed):
        rows[name]={}
        for root in roots:
            path=root+"/"+name
            rows[name][path]=(exact_inode(tool,image,path) if parents[root]=="DIRECTORY_OBSERVED"
                             else {"status":"PARENT_NOT_DIRECT_DIRECTORY","parent_status":parents[root]})
    linker_root="/system/bin/bootstrap"
    bin_parent=exact_inode(tool,image,"/system/bin")
    linker_parent=(exact_inode(tool,image,linker_root) if bin_parent.get("type")=="directory"
                   else {"status":"PARENT_NOT_DIRECT_DIRECTORY"})
    linker_candidate=(exact_inode(tool,image,linker_root+"/linkerconfig")
                      if linker_parent.get("type")=="directory"
                      else {"status":"PARENT_NOT_DIRECT_DIRECTORY","parent_status":linker_parent["status"]})
    return {"status":"ORIGINAL_APEXD_DIRECT_INODE_CANDIDATES_ONLY",
            "directory_observations":parents,"libraries":rows,
            "linkerconfig_bootstrap_candidate":linker_candidate,
            "runtime_apex_providers_inspected":False,"namespace_resolution_verified":False,
            "dependency_closure_verified":False,"safe_to_flash":False}


def inspect_direct_provider_elfs(tool,image,scratch,candidates):
    """Inspect regular direct candidates; do not select a linker namespace."""
    if (candidates.get("status")!="ORIGINAL_APEXD_DIRECT_INODE_CANDIDATES_ONLY" or
            candidates.get("safe_to_flash") is not False):
        raise ValueError("Original direct inode evidence required")
    libraries=candidates["libraries"]
    if not 1<=len(libraries)<=64:
        raise ValueError("Direct provider count outside bound")
    roots=("/system/lib","/lib","/system/lib/bootstrap","/lib/bootstrap")
    rows={}
    edges=set()
    budget=0
    for name,options in sorted(libraries.items()):
        if (not re.fullmatch(r"[A-Za-z0-9_+.-]+[.]so",name) or len(name)>255 or
                set(options)!={root+"/"+name for root in roots}):
            raise ValueError("Invalid direct provider paths")
        rows[name]={}
        for path,entry in sorted(options.items()):
            if entry.get("status")!="EXACT_INODE_OBSERVED" or entry.get("type")!="regular":
                continue
            size=entry["bytes"]
            if not 0<size<=MAX_BINARY:
                raise ValueError("Direct provider outside member bound")
            budget+=size
            if budget>64*1024*1024:
                raise ValueError("Direct provider byte budget exceeded")
            if exact_inode(tool,image,path)!=entry:
                raise ValueError("Original direct provider inode changed")
            raw=ext4_member(tool,image,path,MAX_BINARY,scratch)
            if raw is None or len(raw)!=size:
                raise ValueError("Original direct provider member changed")
            context,label=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
            row={"bytes":size,"sha256":sha(raw),"context":context,"xattr_sha256":sha(label)}
            try:
                elf=inspect_elf(raw)
            except ValueError as exc:
                row.update(status="ELF_REVIEW_REQUIRED",reason=str(exc))
            else:
                row.update(status="ORIGINAL_DIRECT_PROVIDER_ELF_STATIC_ONLY",abi=elf["abi"],
                           elf_type=elf["elf_type"],soname=elf["soname"],needed=elf["needed"],
                           custom_search_path=elf["custom_search_path"],
                           arm32_soname_matches=(elf["abi"]=="arm" and
                               elf["elf_type"]=="ET_DYN" and elf["soname"]==name))
                if row["arm32_soname_matches"]:
                    edges.update(elf["needed"])
            rows[name][path]=row
    covered=sorted(name for name,options in rows.items()
                   if any(row.get("arm32_soname_matches") is True for row in options.values()))
    return {"status":"ORIGINAL_APEXD_DIRECT_PROVIDER_ELFS_STATIC_ONLY",
            "libraries":rows,"arm32_soname_candidate_names":covered,
            "direct_names_without_matching_elf":sorted(set(libraries)-set(covered)),
            "additional_needed_names":sorted(edges-set(libraries)),
            "bytes_inspected":budget,"namespace_resolution_verified":False,
            "dependency_closure_verified":False,"safe_to_flash":False}


def inspect_transitive_candidates(tool,image,scratch,direct):
    """Bounded static graph expansion. No provider selection or linker execution."""
    if (direct.get("status")!="ORIGINAL_APEXD_DIRECT_PROVIDER_ELFS_STATIC_ONLY" or
            direct.get("dependency_closure_verified") is not False or
            direct.get("safe_to_flash") is not False):
        raise ValueError("Original direct ELF evidence required")
    seen=set(direct["libraries"])
    covered=set(direct["arm32_soname_candidate_names"])
    frontier=set(direct["additional_needed_names"])-seen
    waves=[]
    budget=direct["bytes_inspected"]
    for _ in range(4):
        if not frontier:
            break
        if len(seen|frontier)>64:
            raise ValueError("APEXD graph exceeds name budget")
        names=sorted(frontier)
        candidates=inspect_apexd_direct_candidates(tool,image,names)
        providers=inspect_direct_provider_elfs(tool,image,scratch,candidates)
        if set(providers["libraries"])!=frontier:
            raise ValueError("Transitive provider coverage mismatch")
        budget+=providers["bytes_inspected"]
        if budget>128*1024*1024:
            raise ValueError("APEXD graph exceeds total byte budget")
        waves.append({"requested_names":names,"inode_candidates":candidates,"providers":providers})
        seen.update(frontier)
        covered.update(providers["arm32_soname_candidate_names"])
        frontier=set(providers["additional_needed_names"])-seen
    return {"status":"ORIGINAL_APEXD_TRANSITIVE_CANDIDATES_STATIC_ONLY",
            "waves":waves,"inspected_names":sorted(seen),
            "system_candidate_names":sorted(covered),
            "names_without_system_candidate":sorted(seen-covered),
            "uninspected_frontier":sorted(frontier),"bytes_inspected":budget,
            "namespace_resolution_verified":False,"dependency_closure_verified":False,
            "safe_to_flash":False}


def correlate_runtime_bootstrap(system,runtime,source):
    """Bind the static System graph to the original, unactivated Runtime APEX."""
    if (system.get("source_sha")!=source or runtime.get("source_sha")!=source or
            system.get("partition")!="system" or
            system.get("image_sha256")!=runtime.get("system_sha256") or
            runtime.get("status")!="WEAR51_MINIMAL_ARM32_RUNTIME_STATIC_ONLY" or
            runtime.get("apex_activation_verified") is not False or
            any(r.get("safe_to_flash") is not False for r in (system,runtime))):
        raise ValueError("Same-head original System and Runtime APEX evidence required")
    graph=system["early_boot_dependency_inventory"]["executables"]["/system/bin/apexd"]["transitive_candidates"]
    if (graph.get("status")!="ORIGINAL_APEXD_TRANSITIVE_CANDIDATES_STATIC_ONLY" or
            graph.get("safe_to_flash") is not False or
            graph.get("dependency_closure_verified") is not False):
        raise ValueError("Original transitive graph required")
    module=runtime["modules"]["com.android.runtime"]
    if module.get("status")!="SELECTED_APEX_MEMBERS_STATIC_ONLY":
        raise ValueError("Original Runtime APEX members required")
    members=module["members"]
    linker=members["/bin/linker"]
    config=members["/bin/linkerconfig"]
    for row in (linker,config):
        if (row.get("status")!="OBSERVED" or row.get("kind")!="ELF_STATIC_ONLY" or
                row.get("abi")!="arm" or row.get("elf_type")!="ET_DYN" or
                not re.fullmatch(r"[a-f0-9]{64}",row.get("sha256",""))):
            raise ValueError("Original ARM32 Runtime executable evidence required")
    if linker.get("soname")!="ld-android.so" or config.get("soname") is not None:
        raise ValueError("Unexpected Runtime executable SONAME")
    system_names=set(graph["system_candidate_names"])
    missing=set(graph["names_without_system_candidate"])
    return {"status":"ORIGINAL_APEX_BOOTSTRAP_PROVIDER_REVIEW_ONLY","source_sha":source,
            "system_sha256":system["image_sha256"],"runtime_apex_sha256":module["package_sha256"],
            "linker_provider":{"path":"/apex/com.android.runtime/bin/linker",**linker},
            "linkerconfig":{"path":"/apex/com.android.runtime/bin/linkerconfig",**config},
            "names_without_system_or_linker_candidate":sorted(missing-{"ld-android.so"}),
            "linkerconfig_names_without_system_or_linker_candidate":sorted(
                set(config["needed"])-system_names-{"ld-android.so"}),
            "uninspected_frontier":graph["uninspected_frontier"],
            "namespace_resolution_verified":False,"dependency_closure_verified":False,
            "services_started":False,"apex_activated":False,"safe_to_flash":False}


BOOTSTRAP_BIONIC=("libc.so","libm.so","libdl.so","libdl_android.so")


def build_bootstrap_manifest(system,runtime,source):
    """Select explicit diagnostic inputs only; no executable payload or mounts."""
    review=correlate_runtime_bootstrap(system,runtime,source)
    if any(review[k] for k in ("names_without_system_or_linker_candidate",
                              "linkerconfig_names_without_system_or_linker_candidate",
                              "uninspected_frontier")):
        raise ValueError("Unresolved static bootstrap input names")
    inv=system["early_boot_dependency_inventory"]
    exe=inv["executables"]["/system/bin/apexd"]
    graph=exe["transitive_candidates"]
    direct=exe["direct_provider_elfs"]
    if graph["names_without_system_candidate"]:
        raise ValueError("Missing System provider candidates")
    module=runtime["modules"]["com.android.runtime"]
    members=module["members"]
    rows={}
    def add(path,origin,source_path,row):
        if (path in rows or not re.fullmatch(r"[a-f0-9]{64}",row.get("sha256","")) or
                not isinstance(row.get("bytes"),int) or not 0<row["bytes"]<=MAX_BINARY):
            raise ValueError("Invalid or duplicate diagnostic input")
        rows[path]={"origin":origin,"source_path":source_path,"sha256":row["sha256"],
                    "bytes":row["bytes"],"context":row.get("context"),
                    "xattr_sha256":row.get("xattr_sha256")}
    for report in [direct]+[w["providers"] for w in graph["waves"]]:
        for name,options in sorted(report["libraries"].items()):
            path=("/system/lib/bootstrap/" if name in BOOTSTRAP_BIONIC else "/system/lib/")+name
            row=options.get(path,{})
            if (not re.fullmatch(r"[A-Za-z0-9_+.-]+[.]so",name) or
                    row.get("arm32_soname_matches") is not True or
                    row.get("soname")!=name or row.get("abi")!="arm" or
                    row.get("elf_type")!="ET_DYN" or row.get("custom_search_path") is not False):
                raise ValueError("Expected explicit System library provider: "+name)
            expected=("system_bootstrap_lib_file" if name in BOOTSTRAP_BIONIC else "system_lib_file")
            if row.get("context")!="u:object_r:"+expected+":s0":
                raise ValueError("Unexpected original provider context")
            add(path,"system",path,row)
    names={p.rsplit("/",1)[1] for p in rows}
    if names!=set(graph["inspected_names"]) or names!=set(graph["system_candidate_names"]):
        raise ValueError("Static manifest graph coverage mismatch")
    for report in [direct]+[w["providers"] for w in graph["waves"]]:
        for name,options in report["libraries"].items():
            path=("/system/lib/bootstrap/" if name in BOOTSTRAP_BIONIC else "/system/lib/")+name
            if set(options[path]["needed"])-names:
                raise ValueError("Manifest omits observed dependency edge")
    if set(exe["static_linkage"]["needed"])-names:
        raise ValueError("Manifest omits direct executable dependency")
    for name in BOOTSTRAP_BIONIC:
        member="/lib/bionic/"+name
        row=members[member]
        system_row=rows["/system/lib/bootstrap/"+name]
        if (row.get("status")!="OBSERVED" or row.get("abi")!="arm" or
                row.get("soname")!=name or row.get("sha256")!=system_row["sha256"] or
                row.get("bytes")!=system_row["bytes"]):
            raise ValueError("Runtime and System bootstrap Bionic differ")
        add("/apex/com.android.runtime"+member,"com.android.runtime",member,row)
    for member in ("/bin/linker","/bin/linkerconfig"):
        add("/apex/com.android.runtime"+member,"com.android.runtime",member,members[member])
    if rows["/system/lib/ld-android.so"]["sha256"]==rows["/apex/com.android.runtime/bin/linker"]["sha256"]:
        raise ValueError("Expected distinct ld-android.so and Runtime linker")
    if exe.get("context")!="u:object_r:apexd_exec:s0":
        raise ValueError("Expected original apexd executable context")
    add("/system/bin/apexd","system","/system/bin/apexd",exe)
    rc=[r for r in inv["service_candidates"] if r["path"]=="/system/etc/init/apexd.rc"]
    if len(rc)!=1 or rc[0].get("context")!="u:object_r:system_file:s0" or not any(
            x["name"]=="apexd-bootstrap" and x["executable"]=="/system/bin/apexd"
            for x in rc[0]["services"]):
        raise ValueError("Expected original bootstrap service definition")
    add(rc[0]["path"],"system",rc[0]["path"],rc[0])
    if len(rows)>80 or sum(r["bytes"] for r in rows.values())>128*1024*1024:
        raise ValueError("Bootstrap diagnostic manifest exceeds bounds")
    return {"status":"ORIGINAL_APEX_BOOTSTRAP_DIAGNOSTIC_MANIFEST_ONLY",
            "source_sha":source,"system_sha256":review["system_sha256"],
            "runtime_apex_sha256":review["runtime_apex_sha256"],
            "members":dict(sorted(rows.items())),"system_library_count":len(names),
            "bionic_byte_identity_count":len(BOOTSTRAP_BIONIC),
            "distinct_ld_android_and_linker":True,
            "runtime_member_labels_verified":False,"payload_staged":False,
            "namespace_resolution_verified":False,"dependency_closure_verified":False,
            "services_started":False,"apex_activated":False,"safe_to_flash":False}



def verify_bootstrap_member(row,raw,context,label):
    """Check original bytes and, when pinned, original inode xattr."""
    if (raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"] or
            not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or
            label.rstrip(b"\0")!=context.encode("ascii") or
            (row["context"] is not None and row["context"]!=context) or
            (row["xattr_sha256"] is not None and row["xattr_sha256"]!=sha(label))):
        raise ValueError("Original bootstrap member identity mismatch")


def bootstrap_directory_origins(members):
    """Derive exact source directory paths, keeping the APEX mountpoint separate."""
    from pathlib import PurePosixPath
    prefix="/apex/com.android.runtime"
    dirs={}
    for path in members:
        if (not re.fullmatch(r"/[A-Za-z0-9_./+-]+",path) or ".." in path or
                str(PurePosixPath(path))!=path or path=="/"):
            raise ValueError("Invalid bootstrap member path")
        for parent in PurePosixPath(path).parents:
            name=str(parent)
            if name in members:
                raise ValueError("Bootstrap file and directory collision")
            if name==prefix or name.startswith(prefix+"/"):
                dirs[name]=("com.android.runtime",name[len(prefix):] or "/")
            elif name=="/" or name=="/apex" or name=="/system" or name.startswith("/system/"):
                dirs[name]=("system",name)
            else:
                raise ValueError("Unexpected bootstrap directory")
    if len(dirs)>32 or not {"/","/apex",prefix,"/system"}<=set(dirs):
        raise ValueError("Incomplete bootstrap directory coverage")
    return dict(sorted(dirs.items()))


def stage_bootstrap_disk(image,system,runtime,output,source,*,qemu_compare=None):
    """Separate non-executable EXT4 inventory disk; never mount or boot it."""
    import os,shutil,subprocess,tempfile
    from r800_extract_ext4 import snapshot_image
    from r800_donor_preflight import digest
    from r800_graphics_donor_binding import checkout_sha
    from r800_art_apex_mapping import ApexReader
    from r800_android_runtime_extract import MAX_APEX
    from r800_wear51_sm_labeled_image import mkfs_options,inspect_ext4_features,stream_sha256
    checkout_sha(source)
    manifest=build_bootstrap_manifest(system,runtime,source)
    pin=manifest["system_sha256"]
    apex_pin=manifest["runtime_apex_sha256"]
    output=Path(output)
    if os.geteuid()==0 or re.search(r'[\s"\\]',str(output)):
        raise ValueError("Private non-root workspace required")
    tools={n:shutil.which(n) for n in ("mke2fs","debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()):
        raise ValueError("EXT4 tools required")
    output.mkdir(mode=0o700,exist_ok=False)
    disk=output/"bootstrap-inventory.ext4"
    report={}
    directories={}
    interpreter_paths={}
    linker_list={"status":"NOT_TESTED","safe_to_flash":False}
    with tempfile.TemporaryDirectory(prefix="bootstrap-work-",dir=output) as tmp:
        work=Path(tmp)
        private=work/"system.img"
        snapshot_image(image,private,pin)
        tool=tools["debugfs"]
        apex_path="/system/apex/com.android.runtime.apex"
        def read_package(requested,limit):
            if requested!=apex_path or limit>MAX_APEX:
                raise ValueError("Unexpected Runtime APEX input")
            return ext4_member(tool,private,requested,limit,work)
        reader=ApexReader([("com.android.runtime",apex_path,apex_pin)],read_package,work)
        atool,apayload,awork,*_=reader.open("com.android.runtime")
        tree=work/"tree"
        tree.mkdir(mode=0o700)
        commands=[]
        for i,(path,row) in enumerate(sorted(manifest["members"].items())):
            origin=row["origin"]
            relative=row["source_path"]
            if origin=="system" and relative==path:
                t,img,scratch=tool,private,work
            elif origin=="com.android.runtime" and path=="/apex/com.android.runtime"+relative:
                t,img,scratch=atool,apayload,awork
            else:
                raise ValueError("Unexpected bootstrap member origin")
            raw=ext4_member(t,img,relative,MAX_BINARY,scratch)
            context,label=read_original_xattr(t,img,relative,stat.S_IFREG,scratch)
            verify_bootstrap_member(row,raw,context,label)
            if path in ("/system/bin/apexd","/apex/com.android.runtime/bin/linkerconfig"):
                from r800_wear51_sm_system import elf_interpreter
                interpreter_paths[path]=elf_interpreter(raw)
            target=tree/path.lstrip("/")
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open("xb") as stream:
                stream.write(raw)
            target.chmod(0o444)
            attr=work/f"label-{i}"
            attr.write_bytes(label)
            commands.extend((f"ea_set -f {attr} {path} security.selinux",
                             f"set_inode_field {path} uid 0",f"set_inode_field {path} gid 0"))
            report[path]={**row,"context":context,"xattr_sha256":sha(label),"mode":0o444}
        for i,(path,(origin,relative)) in enumerate(bootstrap_directory_origins(report).items()):
            t,img,scratch=(tool,private,work) if origin=="system" else (atool,apayload,awork)
            context,label=read_original_xattr(t,img,relative,stat.S_IFDIR,scratch)
            target=tree/path.lstrip("/")
            if not target.is_dir() or target.is_symlink():
                raise ValueError("Missing bootstrap tree directory")
            target.chmod(0o755)
            attr=work/f"dir-label-{i}"
            attr.write_bytes(label)
            commands.extend((f"ea_set -f {attr} {path} security.selinux",
                             f"set_inode_field {path} uid 0",f"set_inode_field {path} gid 0"))
            directories[path]={"origin":origin,"source_path":relative,"context":context,
                               "xattr_sha256":sha(label),"mode":0o755}
        def call(name,*args):
            return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
        with disk.open("xb") as stream:
            stream.truncate(128*1024**2)
        version=call("mke2fs","-V")
        _,options=mkfs_options((version.stdout+version.stderr).decode("ascii"))
        call("mke2fs","-q","-F","-t","ext4","-b","4096","-O",options,"-d",tree,disk)
        plan=work/"commands"
        plan.write_text("\n".join(commands)+"\n")
        call("debugfs","-w","-f",plan,disk)
        call("e2fsck","-f","-n",disk)
        features=inspect_ext4_features(call("dumpe2fs","-h",disk).stdout.decode("ascii"))
        for path,row in sorted(report.items()):
            raw=ext4_member(tool,disk,path,MAX_BINARY,work)
            context,label=read_original_xattr(tool,disk,path,stat.S_IFREG,work)
            verify_bootstrap_member(row,raw,context,label)
            info=call("debugfs","-R","stat "+path,disk).stdout.decode("ascii")
            if not re.search(r"Mode:\s+0*444(?:\s|$)",info) or not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info):
                raise ValueError("Bootstrap inventory file mode or owner mismatch")
        for path,row in sorted(directories.items()):
            context,label=read_original_xattr(tool,disk,path,stat.S_IFDIR,work)
            info=call("debugfs","-R","stat "+path,disk).stdout.decode("ascii")
            if (context!=row["context"] or sha(label)!=row["xattr_sha256"] or
                    not re.search(r"Mode:\s+0*755(?:\s|$)",info) or
                    not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info)):
                raise ValueError("Bootstrap directory label or metadata mismatch")
        if qemu_compare is not None:
            linker_list=probe_apexd_bootstrap_linker(tool,private,work,system,report,qemu_compare)
        reader.verify_unchanged()
        if digest(private,4*1024**3)["sha256"]!=pin or digest(image,4*1024**3)["sha256"]!=pin:
            raise ValueError("Original System changed")
    disk.chmod(0o400)
    with disk.open("rb") as stream:
        disk_pin=stream_sha256(stream)
    checkout_sha(source)
    return {"status":"PRIVATE_APEX_BOOTSTRAP_NONEXEC_EXT4_READBACK_ONLY",
            "source_sha":source,"factory_sha256":system["factory_sha256"],
            "system_sha256":pin,"runtime_apex_sha256":apex_pin,
            "image_sha256":disk_pin,"image_bytes":disk.stat().st_size,"ext4_features":features,
            "members":report,"member_count":len(report),"all_member_bytes_readback_verified":True,
            "all_member_xattrs_readback_verified":True,"runtime_member_labels_verified":True,
            "directories":directories,"directory_count":len(directories),
            "original_pt_interp":interpreter_paths,"bootstrap_linker_list":linker_list,
            "directory_labels_verified":True,"payload_staged":True,"guest_mounted":False,
            "namespace_resolution_verified":False,"services_started":False,
            "apex_activated":False,"safe_to_flash":False}

def inspect_system_members(tool,image,scratch):
    dirs,services,binaries={},[],{}
    seen=set()
    budget=0
    for directory in RC_DIRS:
        listing=list_directory(tool,image,directory)
        dirs[directory]=listing["status"]
        for name,entry in sorted(listing["entries"].items()):
            if not re.fullmatch(r"[A-Za-z0-9_.+-]+\.rc",name) or entry["type"]!="regular":
                continue
            if entry["inode"] in seen:
                continue
            seen.add(entry["inode"])
            size=entry["bytes"]
            if len(seen)>512 or not 0<=size<=MAX_RC:
                raise ValueError("RC inventory exceeds bound")
            budget+=size
            if budget>16*1024*1024:
                raise ValueError("RC inventory byte budget exceeded")
            if not size:
                continue
            path=directory+"/"+name
            raw=ext4_member(tool,image,path,MAX_RC,scratch)
            if raw is None or len(raw)!=size:
                raise ValueError("Original RC member changed")
            candidates=service_candidates(raw)
            if candidates:
                context,label=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
                services.append({"path":path,"bytes":size,"sha256":sha(raw),"context":context,
                                 "xattr_sha256":sha(label),"services":candidates})
                if path=="/system/etc/init/apexd.rc":
                    services[-1]["bootstrap_definition"]=bootstrap_service_definition(raw)
    for directory in ("/system/bin","/bin"):
        parent=exact_inode(tool,image,directory)
        dirs[directory]=parent["status"] if parent["status"]!="EXACT_INODE_OBSERVED" else (
            "DIRECTORY_OBSERVED" if parent["type"]=="directory" else "NOT_DIRECTORY")
        for name in BINARIES:
            path=directory+"/"+name
            if dirs[directory]!="DIRECTORY_OBSERVED":
                binaries[path]={"status":"PARENT_NOT_DIRECT_DIRECTORY","parent_status":dirs[directory]}
                continue
            entry=exact_inode(tool,image,path)
            if entry["status"]=="ABSENT_AT_SELECTED_PATH":
                binaries[path]=entry
                continue
            row={**entry}
            if entry["type"]=="symlink":
                row.update(inspect_zygote_candidate_inode(tool,image,path))
            elif entry["type"]=="regular" and 0<entry["bytes"]<=MAX_BINARY:
                raw=ext4_member(tool,image,path,MAX_BINARY,scratch)
                if raw is None or len(raw)!=entry["bytes"]:
                    raise ValueError("Original executable member changed")
                context,label=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
                row.update(status="ORIGINAL_EXECUTABLE_HEADER_ONLY",sha256=sha(raw),context=context,
                           xattr_sha256=sha(label),elf_magic=raw[:4]==b"\x7fELF",
                           elf_class=raw[4] if raw[:4]==b"\x7fELF" and len(raw)>=20 else None,
                           elf_machine=int.from_bytes(raw[18:20],"little") if len(raw)>=20 and raw[:6] in
                           (b"\x7fELF\x01\x01",b"\x7fELF\x02\x01") else None)
                if path == "/system/bin/apexd":
                    elf=inspect_elf(raw)
                    if elf["abi"]!="arm" or not elf["has_dynamic"] or not elf["needed"]:
                        raise ValueError("Unexpected original apexd ELF dependency contract")
                    row["static_linkage"]={k:elf[k] for k in (
                        "abi","elf_type","needed","has_dynamic","custom_search_path","soname")}
                    row["static_linkage"]["dependency_closure_verified"]=False
                    row["interpreter"]=inspect_original_interpreter(tool,image,scratch,raw)
                    row["direct_candidates"]=inspect_apexd_direct_candidates(tool,image,elf["needed"])
                    row["direct_provider_elfs"]=inspect_direct_provider_elfs(
                        tool,image,scratch,row["direct_candidates"])
                    row["transitive_candidates"]=inspect_transitive_candidates(
                        tool,image,scratch,row["direct_provider_elfs"])
            else:
                row["status"]="INODE_REVIEW"
            binaries[path]=row
    return {"status":"ORIGINAL_EARLY_BOOT_DEPENDENCY_INVENTORY_ONLY","directories":dirs,
            "rc_regular_inodes_inspected":len(seen),"rc_bytes_inspected":budget,
            "service_candidates":services,"executables":binaries,
            "service_registered_verified":False,"executable_dependencies_verified":False,
            "apex_activated":False,"safe_to_flash":False}


def correlate(system,action,lexical,labels,source):
    if (system.get("source_sha")!=source or system.get("partition")!="system" or
            action.get("source_sha")!=source or lexical.get("source_sha")!=source or
            action.get("status")!="VIRT_WEAR51_EARLY_INIT_EXECUTION_BOUNDARY_ONLY" or
            lexical.get("status")!="ORIGINAL_EARLY_INIT_LEXICAL_ACTION_INVENTORY_ONLY" or
            any(r.get("safe_to_flash") is not False for r in (system,action,lexical))):
        raise ValueError("Same-head early-init evidence required")
    inv=system["early_boot_dependency_inventory"]
    if inv.get("status")!="ORIGINAL_EARLY_BOOT_DEPENDENCY_INVENTORY_ONLY" or inv.get("safe_to_flash") is not False:
        raise ValueError("Original dependency inventory required")
    bootstrap=[r for r in inv["service_candidates"] if any(
        item["name"]=="apexd-bootstrap" and item["executable"]=="/system/bin/apexd"
        for item in r["services"])]
    apexd=inv["executables"].get("/system/bin/apexd",{})
    linkage=apexd.get("static_linkage",{})
    if (len(bootstrap)!=1 or bootstrap[0]["path"]!="/system/etc/init/apexd.rc" or
            bootstrap[0]["context"]!="u:object_r:system_file:s0" or
            apexd.get("context")!="u:object_r:apexd_exec:s0" or
            linkage.get("abi")!="arm" or not linkage.get("needed") or
            linkage.get("dependency_closure_verified") is not False):
        raise ValueError("Original apexd bootstrap static evidence incomplete")
    candidates=apexd.get("direct_candidates",{})
    if (candidates.get("status")!="ORIGINAL_APEXD_DIRECT_INODE_CANDIDATES_ONLY" or
            set(candidates.get("libraries",{}))!=set(linkage["needed"]) or
            any(candidates.get(k) is not False for k in (
                "runtime_apex_providers_inspected","namespace_resolution_verified",
                "dependency_closure_verified","safe_to_flash"))):
        raise ValueError("Original apexd direct candidate evidence incomplete")
    providers=apexd.get("direct_provider_elfs",{})
    if (providers.get("status")!="ORIGINAL_APEXD_DIRECT_PROVIDER_ELFS_STATIC_ONLY" or
            set(providers.get("libraries",{}))!=set(linkage["needed"]) or
            any(providers.get(k) is not False for k in (
                "namespace_resolution_verified","dependency_closure_verified","safe_to_flash"))):
        raise ValueError("Original apexd direct provider ELF evidence incomplete")
    commands={r["line"]:r["command"] for block in lexical["blocks"] for r in block["commands"]}
    messages=action["early_init_console_messages"]
    expected={83:("exec_start","exec_start apexd-bootstrap","Service not found"),
              84:("perform_apex_config","perform_apex_config --bootstrap","failed to execute linkerconfig")}
    failures=[]
    for line,(command,literal,error) in expected.items():
        matches=[m for m in messages if "Command '"+literal+"'" in m and
                 f"{BOOT_RC}:{line})" in m and error in m]
        if commands.get(line)!=command or len(matches)!=1:
            raise ValueError("Expected early-init command failure not observed")
        failures.append({"source_line":line,"command":command,"message":matches[0]})
    if labels.get("source_sha")!=source or labels.get("safe_to_flash") is not False:
        raise ValueError("Same-head source context labels required")
    return {"status":"ORIGINAL_EARLY_BOOT_DEPENDENCY_FAILURE_CORRELATION_ONLY","source_sha":source,
            "factory_sha256":system["factory_sha256"],"command_failures":failures,
            "inventory":inv,"original_context_inode_labels":labels["partitions"],
            "observed_vendor_context_read_denials":action["vendor_init_rootfs_file_context_read_denials"],
            "original_rc_staged":False,"services_started":False,"apex_activated":False,
            "policy_changed":False,"safe_to_flash":False}


def bootstrap_transport_manifest(report):
    if (report.get("status")!="PRIVATE_APEX_BOOTSTRAP_NONEXEC_EXT4_READBACK_ONLY" or
            report.get("safe_to_flash") is not False or report.get("guest_mounted") is not False or
            report.get("all_member_bytes_readback_verified") is not True or
            report.get("all_member_xattrs_readback_verified") is not True or
            report.get("image_bytes")!=128*1024**2 or report.get("member_count")!=35):
        raise ValueError("Verified original bootstrap inventory disk required")
    rows=report["members"]
    if len(rows)!=35:
        raise ValueError("Unexpected bootstrap member count")
    for path,row in rows.items():
        if (not re.fullmatch(r"/[A-Za-z0-9_./+-]+",path) or ".." in path or len(path)>159 or
                type(row["bytes"]) is not int or not 0<row["bytes"]<=MAX_BINARY or
                row["mode"]!=0o444 or not re.fullmatch(r"[a-f0-9]{64}",row["sha256"])):
            raise ValueError("Invalid bootstrap transport member")
    return "".join(f"{p} {r['bytes']}\n" for p,r in sorted(rows.items())).encode("ascii")


def inspect_bootstrap_transport(log,report,disks):
    from r800_qemu_readonly_disks import inspect_console
    from r800_qemu_user_init import HEARTBEAT_PREFIX
    result=inspect_console(log,disks)
    bootstrap_transport_manifest(report)
    rows=report["members"]
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[f"r800-apex-disk: member={p} bytes={r['bytes']} mode=0444 arm32={int(p!='/system/etc/init/apexd.rc')} read=1".encode()
             for p,r in sorted(rows.items())]
    total=sum(r["bytes"] for r in rows.values())
    markers.append(f"r800-apex-disk: PASS count=35 bytes={total} noexec=1 policy=not-loaded apexd=not-started".encode())
    disk_end=b"r800-virt-disk: PASS count=1 policy=not-loaded android=not-started"
    if ([l for l in lines if l.startswith(b"r800-apex-disk:")]!=markers or
            not lines.index(disk_end)<lines.index(markers[0]) or
            any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:lines.index(markers[-1])])):
        raise ValueError("Incomplete or out-of-order bootstrap transport evidence")
    return {**result,"guest_member_count":35,"guest_arm32_member_count":34,
            "guest_member_bytes_read":total,"guest_member_metadata_verified":True,
            "mount_noexec_verified":True,"original_executable_launched":False,
            "apex_activated":False,"safe_to_flash":False}


def experiment_bootstrap_transport(image,report,inputs,scratch,source):
    import tempfile,subprocess
    from r800_graphics_donor_binding import checkout_sha
    from r800_qemu_readonly_disks import command,disk_archive
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import observe_boot,kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_initramfs_spec import validate_init
    from r800_wear51_sm_disk_transport import verify_config
    from r800_wear51_sm_labeled_image import stream_sha256
    result={"status":"REVIEW_REQUIRED","source_sha":source,"guest_mounted":False,
            "guest_selinux_labels_verified":False,"android_init_started":False,
            "apex_activated":False,"safe_to_flash":False}
    try:
        checkout_sha(source)
        manifest=bootstrap_transport_manifest(report)
        if report["source_sha"]!=source:
            raise ValueError("Bootstrap transport requires same-head disk")
        image,inputs,scratch=map(Path,(image,inputs,scratch))
        pin=report["image_sha256"]
        def verify_disk():
            if (not re.fullmatch(r"[a-f0-9]{64}",pin) or image.is_symlink() or
                    not image.is_file() or image.resolve()!=image.absolute() or
                    image.stat().st_size!=128*1024**2):
                raise ValueError("Invalid private bootstrap disk")
            with image.open("rb") as stream:
                if stream_sha256(stream)!=pin:
                    raise ValueError("Bootstrap disk identity mismatch")
        verify_disk()
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        pid1=inputs/"apex-disk-pid1"
        init=validate_init(pid1/"init")
        spec=read_bounded_json(pid1/"initramfs-evidence.json")
        if spec.get("status")!="NON_RELEASE_INITRAMFS_SPEC_ONLY" or spec.get("init")!=init:
            raise ValueError("Bootstrap PID1 provenance mismatch")
        binary=(pid1/"init").read_bytes()
        if sha(binary)!=init["sha256"] or len(binary)>2*1024**2:
            raise ValueError("Bootstrap PID1 identity mismatch")
        disks=[{"name":"apex_payload","path":image,"bytes":128*1024**2,
                "sha256":pin,"manifest_slot":"vda"}]
        archive=disk_archive(binary,disks,[("galwear-apex-members.list",(0o100400,manifest,0,0))])
        with tempfile.TemporaryDirectory(prefix="wear51-apex-transport-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"transport.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          init_sha256=init["sha256"],archive_sha256=sha(archive),guest_launch_attempted=True)
            try:
                live=observe_boot(command(kernel,cpio,disks),log)
                markers=inspect_bootstrap_transport(log.read_bytes(),report,disks)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk()
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or validate_init(pid1/"init")!=init:
                raise ValueError("Bootstrap transport inputs changed")
            checkout_sha(source)
            result.update(live,**markers,status="VIRT_WEAR51_APEX_BOOTSTRAP_EXT4_TRANSPORT_ONLY",guest_mounted=True)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result


def bootstrap_policy_manifest(report):
    bootstrap_transport_manifest(report)
    dirs=report["directories"]
    origins=bootstrap_directory_origins(report["members"])
    if (report.get("directory_labels_verified") is not True or
            report.get("directory_count")!=len(dirs) or set(dirs)!=set(origins)):
        raise ValueError("Complete original bootstrap directory evidence required")
    for path,row in dirs.items():
        if (row["origin"],row["source_path"])!=origins[path] or row["mode"]!=0o755:
            raise ValueError("Unexpected bootstrap directory identity")
    lines=[]
    for path,row in sorted({**dirs,**report["members"]}.items()):
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or
                len(row["context"])>95 or not re.fullmatch(r"[a-f0-9]{64}",row["xattr_sha256"])):
            raise ValueError("Invalid original bootstrap label evidence")
        if path!="/":
            lines.append(f"{path} {row['context']} {row.get('bytes',0)} {row['mode']:04o}\n")
    raw="".join(lines).encode("ascii")
    if not 0<len(raw)<16384:
        raise ValueError("Bootstrap policy manifest outside bound")
    return raw


def inspect_bootstrap_policy(log,report):
    from r800_wear51_policy_boot import inspect_init_transition,TRANSITION_MARKERS
    from r800_qemu_user_init import EXPECTED,HEARTBEAT_PREFIX
    result=inspect_init_transition(log)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    manifest=bootstrap_policy_manifest(report).decode("ascii").splitlines()
    apex=b"r800-apex-policy: canonical-apex=PASS same-inode=1 ro=1 noexec=1"
    mount=b"r800-init-policy: mount=PASS block-ro=1 ext4-ro=1 nosuid=1 nodev=1 noexec=1 same-inode=1"
    markers=[mount]
    for row in manifest:
        path,context,size,mode=row.split()
        markers.append(f"r800-init-policy: path={path} label=PASS bytes={size}".encode())
    total=sum(r["bytes"] for r in report["members"].values())
    markers.append(f"r800-init-policy: PASS labels={len(manifest)} files=35 bytes={total} domain=init enforcing=1".encode())
    if ([l for l in lines if l.startswith(b"r800-apex-policy:")]!=[apex] or
            [l for l in lines if l.startswith(b"r800-init-policy:")]!=markers or
            not lines.index(EXPECTED.rstrip(b"\n"))<lines.index(apex)<lines.index(mount)<lines.index(TRANSITION_MARKERS[0]) or
            not lines.index(TRANSITION_MARKERS[-1])<lines.index(markers[1]) or
            any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:lines.index(markers[-1])]) or
            b"CPU features: detected: 32-bit EL0 Support" not in log):
        raise ValueError("Incomplete original APEX enforcing access evidence")
    return {**result,"policy_loaded":True,"enforcing_verified":True,
            "guest_selinux_labels_verified":True,"guest_canonical_label_count":len(manifest),
            "guest_member_count":35,"guest_member_bytes_read":total,
            "canonical_system_same_inode_verified":True,"canonical_apex_same_inode_verified":True,
            "mount_noexec_verified":True,"original_executable_launched":False,
            "apex_activated":False,"safe_to_flash":False}


def experiment_bootstrap_policy(image,report,transport,inventory,policy_root,inputs,scratch,source):
    import tempfile,subprocess
    from r800_graphics_donor_binding import checkout_sha
    from r800_wear51_policy_boot import verified_blob
    from r800_qemu_selinux_transition import make_archive
    from r800_qemu_readonly_disks import command
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import observe_boot,kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_wear51_sm_disk_transport import verify_config
    from r800_wear51_sm_disk_policy import original_command
    from r800_wear51_sm_labeled_image import stream_sha256
    result={"status":"REVIEW_REQUIRED","source_sha":source,"policy_loaded":False,
            "enforcing_verified":False,"guest_selinux_labels_verified":False,
            "android_init_started":False,"apex_activated":False,"safe_to_flash":False}
    try:
        checkout_sha(source)
        manifest=bootstrap_policy_manifest(report)
        if (any(r.get("source_sha")!=source or r.get("safe_to_flash") is not False
                for r in (report,transport,inventory)) or
                inventory["factory_sha256"]!=report["factory_sha256"] or
                transport["image_sha256"]!=report["image_sha256"] or
                transport["status"]!="VIRT_WEAR51_APEX_BOOTSTRAP_EXT4_TRANSPORT_ONLY" or
                transport["disk_hash_unchanged"] is not True or transport["mount_noexec_verified"] is not True or
                transport["guest_member_count"]!=35 or transport["android_init_started"] is not False):
            raise ValueError("Same-head original bootstrap transport and policy required")
        image,policy_root,inputs,scratch=map(Path,(image,policy_root,inputs,scratch))
        pin=report["image_sha256"]
        def verify_disk():
            if (not re.fullmatch(r"[a-f0-9]{64}",pin) or image.is_symlink() or
                    not image.is_file() or image.resolve()!=image.absolute() or
                    image.stat().st_size!=128*1024**2):
                raise ValueError("Invalid private bootstrap disk")
            with image.open("rb") as stream:
                if stream_sha256(stream)!=pin:
                    raise ValueError("Bootstrap disk identity mismatch")
        verify_disk()
        policy_path=policy_root/"original-policy"
        if (policy_root.is_symlink() or not policy_root.is_dir() or policy_root.stat().st_mode&0o077 or
                policy_path.is_symlink() or not policy_path.is_file() or policy_path.stat().st_mode&0o222):
            raise ValueError("Missing retained original private policy")
        policy=verified_blob(inventory,policy_root)
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        if transport["kernel_sha256"]!=kpin or transport["config_sha256"]!=cfg["config_sha256"]:
            raise ValueError("Bootstrap transport kernel differs")
        pid1=inputs/"policy-pid1-apex-disk"
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,
                                      {"galwear-init-policy.list":manifest})
        with tempfile.TemporaryDirectory(prefix="wear51-apex-policy-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"policy.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          init_sha256=init_sha,archive_sha256=sha(archive),policy_sha256=sha(policy),
                          guest_launch_attempted=True)
            try:
                live=observe_boot(original_command(command(kernel,cpio,[{"name":"apex_payload","path":image}])),log)
                markers=inspect_bootstrap_policy(log.read_bytes(),report)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk()
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or verified_blob(inventory,policy_root)!=policy:
                raise ValueError("Original bootstrap policy inputs changed")
            checkout_sha(source)
            result.update(live,**markers,status="VIRT_WEAR51_APEX_BOOTSTRAP_ENFORCING_ACCESS_ONLY")
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result


def review_bootstrap_execution(system,disk,access,inventory,policy_root,source,tool=None):
    """Observe original interpreter and service transition rules; never execute donor binaries."""
    import shutil,subprocess,tempfile
    from r800_graphics_donor_binding import checkout_sha
    from r800_donor_preflight import digest
    from r800_wear51_policy_boot import verified_blob,unconditional_allow,unconditional_transition
    checkout_sha(source)
    if (any(r.get("source_sha")!=source or r.get("safe_to_flash") is not False
            for r in (system,disk,access,inventory)) or
            system["factory_sha256"]!=disk["factory_sha256"] or
            inventory["factory_sha256"]!=disk["factory_sha256"] or
            system["image_sha256"]!=disk["system_sha256"] or
            access.get("status")!="VIRT_WEAR51_APEX_BOOTSTRAP_ENFORCING_ACCESS_ONLY" or
            access["image_sha256"]!=disk["image_sha256"] or
            any(access.get(k) is not True for k in ("enforcing_verified","init_domain_entered",
                "disk_hash_unchanged","mount_noexec_verified","guest_selinux_labels_verified")) or
            access.get("original_executable_launched") is not False):
        raise ValueError("Same-head original enforcing access evidence required")
    inv=system["early_boot_dependency_inventory"]
    executable=inv["executables"]["/system/bin/apexd"]
    rc=[r for r in inv["service_candidates"] if r["path"]=="/system/etc/init/apexd.rc"]
    if len(rc)!=1:
        raise ValueError("Expected single original apexd.rc")
    service=rc[0]["bootstrap_definition"]
    members=disk["members"]
    paths=disk["original_pt_interp"]
    if (set(paths)!={"/system/bin/apexd","/apex/com.android.runtime/bin/linkerconfig"} or
            executable["interpreter"]["path"]!=paths["/system/bin/apexd"] or
            executable["sha256"]!=members["/system/bin/apexd"]["sha256"] or
            rc[0]["sha256"]!=members[rc[0]["path"]]["sha256"]):
        raise ValueError("Original service and interpreter identity mismatch")
    raw=verified_blob(inventory,policy_root)
    if sha(raw)!=access["policy_sha256"]:
        raise ValueError("Original enforcing policy identity mismatch")
    tool=Path(tool or shutil.which("sesearch") or "").resolve(strict=True)
    if not tool.is_file():
        raise ValueError("sesearch required")
    tool_pin=digest(tool,64*1024**2)["sha256"]
    checks=[]
    transitions=[]
    types=(("apexd","apexd_exec"),("linkerconfig","linkerconfig_exec"))
    rules=set()
    for domain,entry in types:
        rules.add(("init",domain,"process","transition"))
        rules.add((domain,entry,"file","entrypoint"))
        for perm in ("getattr","open","read","execute","map"):
            rules.add(("init",entry,"file",perm))
            for provider in ("system_linker_exec","system_bootstrap_lib_file","system_lib_file"):
                rules.add((domain,provider,"file",perm))
        rules.add(("init",entry,"file","execute_no_trans"))
        for target in ("system_file","system_lib_file","system_bootstrap_lib_file","apex_mnt_dir"):
            rules.add((domain,target,"dir","search"))
    with tempfile.TemporaryDirectory(prefix="apex-policy-query-",dir=policy_root) as tmp:
        policy=Path(tmp)/"policy"
        policy.write_bytes(raw)
        def query(args):
            proc=subprocess.run([str(tool),*args,str(policy)],capture_output=True,
                                text=True,timeout=30,check=True)
            if len(proc.stdout)>1024*1024:
                raise ValueError("APEX policy query output exceeds bound")
            return proc.stdout.splitlines()
        for domain,target,klass,perm in sorted(rules):
            matches=unconditional_allow(query(["--allow","-s",domain,"-t",target,
                    "-c",klass,"-p",perm]),klass,perm)
            checks.append({"source":domain,"target":target,"class":klass,"permission":perm,
                           "unconditional_rule_observed":bool(matches),"matching_rules":matches[:20]})
        for domain,entry in types:
            matches=unconditional_transition(query(["-T","-s","init","-t",entry,"-c","process"]),
                                             "init",entry,domain)
            transitions.append({"source":"init","executable":entry,"target":domain,
                                "direct_transition_observed":bool(matches),"matching_rules":matches[:20]})
        if policy.read_bytes()!=raw or verified_blob(inventory,policy_root)!=raw or digest(tool,64*1024**2)["sha256"]!=tool_pin:
            raise ValueError("Original APEX policy query inputs changed")
    checkout_sha(source)
    return {"status":"ORIGINAL_APEX_BOOTSTRAP_EXECUTION_PREFLIGHT_ONLY","source_sha":source,
            "factory_sha256":disk["factory_sha256"],"image_sha256":disk["image_sha256"],
            "policy_sha256":sha(raw),"sesearch_sha256":tool_pin,
            "original_bootstrap_service":service,"original_pt_interp":paths,
            "apexd_system_interpreter_observation":executable["interpreter"],
            "interpreter_paths_absent_from_diagnostic_members":sorted(set(paths.values())-set(members)),
            "checks":checks,"transitions":transitions,"original_rc_registered":False,
            "interpreter_runtime_mapping_verified":False,"runtime_transition_verified":False,
            "services_started":False,"apex_activated":False,"safe_to_flash":False}


def probe_apexd_bootstrap_linker(tool,image,scratch,system,members,qemu_compare):
    """Run only original bootstrap linker --list in the existing isolated user emulator."""
    import os,json,shutil,subprocess,tempfile
    from r800_wear51_art_probe import run_case
    from r800_wear51_init_payload import INIT_LIST_CONFIG
    linker="/system/bin/bootstrap/linker"
    target="/system/bin/apexd"
    stub="/system/lib/ld-android.so"
    libc="/system/lib/bootstrap/libc.so"
    result={"status":"REVIEW_REQUIRED","apexd_main_executed":False,
            "synthetic_namespace":True,"selinux_policy_loaded":False,
            "dependency_closure_verified":False,"services_started":False,
            "apex_activated":False,"safe_to_flash":False}
    try:
        if os.geteuid()==0:
            raise ValueError("Non-root comparator required")
        exe=system["early_boot_dependency_inventory"]["executables"][target]
        observed=exe["interpreter"]
        row=observed["inode"]
        if (observed["path"]!=linker or row.get("type")!="regular" or row.get("abi")!="arm" or
                row.get("soname")!="ld-android.so" or row.get("elf_type")!="ET_DYN" or
                row.get("context")!="u:object_r:system_linker_exec:s0"):
            raise ValueError("Exact original bootstrap linker required")
        graph=exe["transitive_candidates"]
        names=set(graph["inspected_names"])
        if graph["names_without_system_candidate"] or graph["uninspected_frontier"] or len(names)!=27:
            raise ValueError("Complete original static candidates required")
        selected={p:r for p,r in members.items()
                  if p==target or (p.startswith("/system/lib/") and p.endswith(".so") and p!=stub)}
        selected[linker]=row
        if ({p.rsplit("/",1)[-1] for p in selected if p not in (target,linker)}!=names-{"ld-android.so"} or
                not {target,linker,libc}<=set(selected) or stub not in members):
            raise ValueError("Unexpected bootstrap comparator input set")
        work=Path(qemu_compare)
        qemu=work/"extracted/usr/bin/qemu-arm-static"
        meta=json.loads((work/"comparator.json").read_text())
        if (qemu.is_symlink() or not qemu.is_file() or sha(qemu.read_bytes())!=meta["qemu_sha256"] or
                meta["host_install_performed"] is not False or
                subprocess.check_output([str(qemu),"--version"],text=True,timeout=10).splitlines()[0]!=meta["qemu_version"] or
                not meta["qemu_version"].startswith("qemu-arm version 8.2.2")):
            raise ValueError("Original comparator provenance mismatch")
        bwrap=shutil.which("bwrap")
        if not bwrap:
            raise ValueError("Sandbox unavailable")
        with tempfile.TemporaryDirectory(prefix="apexd-linker-list-",dir=scratch) as tmp:
            private=Path(tmp)
            guest=private/"guest"
            for p in ("system/bin/bootstrap","system/lib/bootstrap","dev","proc","tmp","data","linkerconfig"):
                (guest/p).mkdir(parents=True,exist_ok=True)
            (guest/"qemu").touch()
            staged={}
            total=0
            for path,evidence in sorted(selected.items()):
                raw=ext4_member(tool,image,path,MAX_BINARY,scratch)
                if raw is None or len(raw)!=evidence["bytes"] or sha(raw)!=evidence["sha256"]:
                    raise ValueError("Original comparator member changed")
                total+=len(raw)
                if total>128*1024**2:
                    raise ValueError("Comparator payload exceeds bound")
                file=guest/path.lstrip("/")
                with file.open("xb") as stream:
                    stream.write(raw)
                file.chmod(0o555 if path==linker else 0o444)
                staged[path]=evidence["sha256"]
            config=guest/"linkerconfig/ld.config.txt"
            config.write_text(INIT_LIST_CONFIG)
            args=[linker,"--list",target]
            case=run_case(str(qemu),bwrap,guest,private,"apexd-bootstrap-linker-list",args,staged)
            result.update(case=case,arguments=args,staged_sha256=staged,
                          original_linker_sha256=row["sha256"],omitted_system_ld_android_sha256=members[stub]["sha256"],
                          config_sha256=sha(INIT_LIST_CONFIG.encode()),qemu_sha256=meta["qemu_sha256"])
            providers={p.rsplit("/",1)[-1] if p!=linker else "ld-android.so"
                       for p in case["resolved_paths"]}
            missing=sorted(names-providers-{"ld-android.so"})
            result["missing_explicit_sonames"]=missing
            result["unreported_interpreter_soname"]="ld-android.so" not in providers
            if case["status"]=="MARKER_PASS" and not missing:
                # Negative control: remove the only staged libc; restore exact bytes even on error.
                file=guest/libc.lstrip("/")
                saved=file.read_bytes()
                file.unlink()
                try:
                    negative=run_case(str(qemu),bwrap,guest,private,"apexd-bootstrap-missing-libc",
                                      args,{p:v for p,v in staged.items() if p!=libc})
                finally:
                    with file.open("xb") as stream:
                        stream.write(saved)
                    file.chmod(0o444)
                combined=negative["stdout_tail"]+"\n"+negative["stderr_tail"]+"\n"+ "\n".join(
                    r["message"] for r in negative["logdw_records"])
                negative_ok=(negative["status"]!="MARKER_PASS" and negative["exit_code"] not in (None,0)
                             and not negative["timeout"] and not negative["output_capped"]
                             and bool(re.search(r"libc[.]so",combined)))
                result.update(missing_libc_control=negative,missing_libc_control_verified=negative_ok,
                              explicit_provider_names_observed=True)
                if negative_ok:
                    result["status"]="ORIGINAL_APEXD_BOOTSTRAP_LINKER_LIST_ONLY"
            if sha(qemu.read_bytes())!=meta["qemu_sha256"] or sha(config.read_bytes())!=result["config_sha256"]:
                raise ValueError("Comparator inputs changed")
            for path,pin in staged.items():
                if sha((guest/path.lstrip("/")).read_bytes())!=pin:
                    raise ValueError("Staged original member changed")
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result.update(status="REVIEW_REQUIRED",reason=str(exc))
    return result


APEXD_EXEC="/system/bin/apexd"
APEXD_INTERP="/system/bin/bootstrap/linker"
APEXD_STUB="/system/lib/ld-android.so"


def apexd_execution_members(system,control,source):
    """Select exactly the original linker-list inputs, never the System ld-android stub."""
    if (system.get("source_sha")!=source or control.get("source_sha")!=source or
            system.get("safe_to_flash") is not False or control.get("safe_to_flash") is not False or
            system["factory_sha256"]!=control["factory_sha256"] or
            system["image_sha256"]!=control["system_sha256"] or
            control["status"]!="PRIVATE_APEX_BOOTSTRAP_NONEXEC_EXT4_READBACK_ONLY" or
            control["directory_labels_verified"] is not True):
        raise ValueError("Same-head original bootstrap control required")
    bootstrap_transport_manifest(control)
    link=control["bootstrap_linker_list"]
    if (link["status"]!="ORIGINAL_APEXD_BOOTSTRAP_LINKER_LIST_ONLY" or
            link["arguments"]!=[APEXD_INTERP,"--list",APEXD_EXEC] or
            link["case"]["status"]!="MARKER_PASS" or link["case"]["exit_code"]!=0 or
            link["missing_explicit_sonames"] or link["missing_libc_control_verified"] is not True or
            link["apexd_main_executed"] is not False or link["safe_to_flash"] is not False):
        raise ValueError("Successful original linker-list and omission control required")
    exe=system["early_boot_dependency_inventory"]["executables"][APEXD_EXEC]
    interp=exe["interpreter"]
    if (interp["path"]!=APEXD_INTERP or interp["inode"]["type"]!="regular" or
            interp["inode"]["abi"]!="arm" or interp["inode"]["soname"]!="ld-android.so" or
            interp["inode"]["context"]!="u:object_r:system_linker_exec:s0"):
        raise ValueError("Original bootstrap interpreter not verified")
    rows={p:dict(r) for p,r in control["members"].items()
          if p==APEXD_EXEC or (re.fullmatch(r"/system/lib/(?:bootstrap/)?[A-Za-z0-9_+.-]+[.]so",p)
                              and p!=APEXD_STUB)}
    rows[APEXD_INTERP]={**interp["inode"],"origin":"system","source_path":APEXD_INTERP}
    if (len(rows)!=28 or set(rows)!=set(link["staged_sha256"]) or
            set(link["case"]["resolved_paths"])!=set(rows)-{APEXD_EXEC,APEXD_INTERP} or
            link["original_linker_sha256"]!=rows[APEXD_INTERP]["sha256"] or
            exe["sha256"]!=rows[APEXD_EXEC]["sha256"] or
            control["members"][APEXD_STUB]["sha256"]!=link["omitted_system_ld_android_sha256"] or
            rows[APEXD_INTERP]["sha256"]==link["omitted_system_ld_android_sha256"]):
        raise ValueError("Unexpected original apexd execution member set")
    for path,row in rows.items():
        if (row["origin"]!="system" or row["source_path"]!=path or
                row["sha256"]!=link["staged_sha256"][path] or
                not re.fullmatch(r"[a-f0-9]{64}",row["sha256"]) or
                not re.fullmatch(r"[a-f0-9]{64}",row["xattr_sha256"]) or
                not 0<row["bytes"]<=MAX_BINARY):
            raise ValueError("Original execution member identity mismatch")
        row["mode"]=0o555 if path in (APEXD_EXEC,APEXD_INTERP) else 0o444
    return dict(sorted(rows.items()))


def stage_apexd_execution_disk(image,control_image,system,control,output,source):
    """Private, separate executable-mode EXT4; no guest mount or process execution."""
    import os,shutil,subprocess,tempfile
    from pathlib import PurePosixPath
    from r800_graphics_donor_binding import checkout_sha
    from r800_extract_ext4 import snapshot_image
    from r800_wear51_sm_labeled_image import mkfs_options,inspect_ext4_features,stream_sha256
    checkout_sha(source)
    rows=apexd_execution_members(system,control,source)
    image,control_image,output=map(Path,(image,control_image,output))
    if os.geteuid()==0 or re.search(r'[\s"\\]',str(output)):
        raise ValueError("Private non-root execution staging required")
    pin=control["image_sha256"]
    system_pin=control["system_sha256"]
    def verify(path,expected,size=None):
        if (path.is_symlink() or not path.is_file() or path.resolve()!=path.absolute() or
                (size is not None and path.stat().st_size!=size)):
            raise ValueError("Invalid private execution input")
        with path.open("rb") as stream:
            if stream_sha256(stream)!=expected:
                raise ValueError("Original execution input identity mismatch")
    verify(control_image,pin,128*1024**2)
    tools={n:shutil.which(n) for n in ("mke2fs","debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()):
        raise ValueError("EXT4 tools required")
    output.mkdir(mode=0o700,exist_ok=False)
    disk=output/"apexd-execution.ext4"
    labels={}
    modes={}
    with tempfile.TemporaryDirectory(prefix="apexd-exec-",dir=output) as tmp:
        work=Path(tmp)
        private=work/"system.img"
        snapshot_image(image,private,system_pin)
        tree=work/"tree"
        tree.mkdir(mode=0o755)
        tool=tools["debugfs"]
        for path,row in rows.items():
            raw=ext4_member(tool,private,path,MAX_BINARY,work)
            context,label=read_original_xattr(tool,private,path,stat.S_IFREG,work)
            verify_bootstrap_member(row,raw,context,label)
            file=tree/path.lstrip("/")
            file.parent.mkdir(parents=True,exist_ok=True)
            file.write_bytes(raw)
            file.chmod(row["mode"])
            modes[path]=stat.S_IFREG|row["mode"]
            for parent in PurePosixPath(path).parents:
                modes[str(parent)]=stat.S_IFDIR|0o755
        commands=[]
        for i,(path,mode) in enumerate(sorted(modes.items())):
            context,label=read_original_xattr(tool,private,path,mode,work)
            labels[path]={"context":context,"xattr_sha256":sha(label)}
            if path in rows:
                if context!=rows[path]["context"] or sha(label)!=rows[path]["xattr_sha256"]:
                    raise ValueError("Original execution label changed")
            elif path in control["directories"]:
                prev=control["directories"][path]
                if context!=prev["context"] or sha(label)!=prev["xattr_sha256"]:
                    raise ValueError("Control directory label changed")
            (tree/path.lstrip("/")).chmod(mode&0o777)
            attr=work/f"label-{i}"
            attr.write_bytes(label)
            commands.extend((f"ea_set -f {attr} {path} security.selinux",
                             f"set_inode_field {path} uid 0",f"set_inode_field {path} gid 0"))
        def call(name,*args):
            return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
        with disk.open("xb") as out:
            out.truncate(128*1024**2)
        version=call("mke2fs","-V")
        _,options=mkfs_options((version.stdout+version.stderr).decode("ascii"))
        call("mke2fs","-q","-F","-t","ext4","-b","4096","-O",options,"-d",tree,disk)
        plan=work/"commands"
        plan.write_text("\n".join(commands)+"\n")
        call("debugfs","-w","-f",plan,disk)
        call("e2fsck","-f","-n",disk)
        features=inspect_ext4_features(call("dumpe2fs","-h",disk).stdout.decode("ascii"))
        for path,mode in sorted(modes.items()):
            context,label=read_original_xattr(tool,disk,path,mode,work)
            info=call("debugfs","-R","stat "+path,disk).stdout.decode("ascii")
            if (labels[path]!={"context":context,"xattr_sha256":sha(label)} or
                    not re.search(r"Mode:\s+0*"+format(mode&0o777,"o")+r"(?:\s|$)",info) or
                    not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info)):
                raise ValueError("Execution disk label, owner or mode mismatch")
            if path in rows:
                verify_bootstrap_member(rows[path],ext4_member(tool,disk,path,MAX_BINARY,work),context,label)
        for absent in (APEXD_STUB,"/system/bin/linker"):
            if exact_inode(tool,disk,absent)["status"]!="ABSENT_AT_SELECTED_PATH":
                raise ValueError("Unexpected interpreter alias or stub")
        verify(private,system_pin)
        verify(image,system_pin)
        verify(control_image,pin,128*1024**2)
    disk.chmod(0o400)
    with disk.open("rb") as stream:
        disk_pin=stream_sha256(stream)
    if disk_pin==pin:
        raise ValueError("Expected distinct execution diagnostic image")
    checkout_sha(source)
    return {"status":"PRIVATE_APEXD_EXECUTION_EXT4_READBACK_ONLY","source_sha":source,
            "factory_sha256":control["factory_sha256"],"system_sha256":system_pin,
            "control_image_sha256":pin,"image_sha256":disk_pin,"image_bytes":disk.stat().st_size,
            "members":rows,"member_count":len(rows),"source_inode_labels":labels,
            "ext4_features":features,"original_pt_interp":APEXD_INTERP,
            "control_disk_unchanged":True,"all_member_bytes_readback_verified":True,
            "all_inode_labels_readback_verified":True,"ld_android_stub_omitted":True,
            "synthetic_linker_config_included":False,"guest_mounted":False,
            "apexd_main_executed":False,"runtime_transition_verified":False,
            "services_started":False,"apex_activated":False,"safe_to_flash":False}


def apexd_execution_policy_manifest(report):
    """Bind the exec diagnostic to the separately verified 28-member disk."""
    from pathlib import PurePosixPath
    if (report["status"]!="PRIVATE_APEXD_EXECUTION_EXT4_READBACK_ONLY" or
            report["safe_to_flash"] is not False or report["guest_mounted"] is not False or
            report["apexd_main_executed"] is not False or report["original_pt_interp"]!=APEXD_INTERP or
            report["image_bytes"]!=128*1024**2 or report["member_count"]!=28 or
            any(report.get(k) is not True for k in ("control_disk_unchanged","all_member_bytes_readback_verified",
                "all_inode_labels_readback_verified","ld_android_stub_omitted"))):
        raise ValueError("Verified original apexd execution disk required")
    rows=report["members"]
    labels=report["source_inode_labels"]
    if (len(rows)!=28 or not {APEXD_EXEC,APEXD_INTERP}<=set(rows) or APEXD_STUB in rows or
            any(p not in (APEXD_EXEC,APEXD_INTERP) and
                not re.fullmatch(r"/system/lib/(?:bootstrap/)?[A-Za-z0-9_+.-]+[.]so",p) for p in rows)):
        raise ValueError("Unexpected apexd execution member set")
    expected=set(rows)
    for path in rows:
        expected.update(str(p) for p in PurePosixPath(path).parents)
    if set(labels)!=expected:
        raise ValueError("Incomplete apexd execution inode labels")
    lines=[]
    for path in sorted(expected-{"/"}):
        label=labels[path]
        row=rows.get(path,{"bytes":0,"mode":0o755})
        mode=0o555 if path in (APEXD_EXEC,APEXD_INTERP) else 0o444 if path in rows else 0o755
        if (row["mode"]!=mode or len(path)>159 or
                not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",label["context"]) or
                len(label["context"])>95 or not re.fullmatch(r"[a-f0-9]{64}",label["xattr_sha256"]) or
                (path in rows and (not 0<row["bytes"]<=MAX_BINARY or row["context"]!=label["context"]
                                  or row["xattr_sha256"]!=label["xattr_sha256"]))):
            raise ValueError("Invalid execution member label or mode")
        lines.append(f"{path} {label['context']} {row['bytes']} {mode:04o}\n")
    raw="".join(lines).encode("ascii")
    if len(raw)>=16384:
        raise ValueError("Execution manifest exceeds private argv bound")
    return raw


def observe_apexd_bootstrap_progress(window,ready,setup,err):
    """Distinguish original main entry and scan progress from activation."""
    start=b"apexd: Started. subcommand = --bootstrap"
    roots=("/odm/apex","/vendor/apex","/product/apex","/system_ext/apex","/system/apex")
    scans=[]
    absent=[]
    counts=[]
    started=window.count(start)==1
    if window.count(start)>1 or (started and (not ready or setup or err)):
        raise ValueError("Contradictory original apexd main evidence")
    after=window[window.index(start)+1:] if started else []
    for line in after:
        scan=re.fullmatch(rb"apexd-bootstrap: Scanning (/\S+) for pre-installed ApexFiles",line)
        skip=re.fullmatch(rb"apexd-bootstrap: (/\S+) does not exist[.] Skipping",line)
        count=re.fullmatch(rb"apexd-bootstrap: Need to pre-allocate ([0-9]+) loop devices for ([0-9]+) APEX packages",line)
        if scan:
            path=scan[1].decode("ascii")
            if path not in roots or path in scans or counts:
                raise ValueError("Unexpected original apexd scan order")
            scans.append(path)
        elif skip:
            path=skip[1].decode("ascii")
            if not scans or path!=scans[-1] or path in absent or counts:
                raise ValueError("Unexpected original apexd missing directory marker")
            absent.append(path)
        elif count:
            counts.append(tuple(map(int,count.groups())))
    if scans!=list(roots[:len(scans)]) or len(counts)>1 or (counts and scans!=list(roots)):
        raise ValueError("Incomplete or contradictory original apexd scan sequence")
    return {"apexd_main_executed_verified":started,"original_scan_roots":scans,
            "original_scan_missing_roots":absent,
            "loop_preallocation_requested":counts[0][0] if counts else None,
            "preinstalled_apex_count_observed":counts[0][1] if counts else None,
            "apex_scan_complete_observed":bool(counts),
            "apex_activation_verified":False}



def apexd_runtime_scan_manifest(report,scan):
    """Extend the verified execution manifest by exactly one original packaged APEX."""
    base=apexd_execution_policy_manifest(report)
    path="/system/apex/com.android.runtime.apex"
    directory="/system/apex"
    if (scan.get("status")!="PRIVATE_APEXD_RUNTIME_PACKAGE_SCAN_DISK_READBACK_ONLY" or
            any(scan.get(k)!=report.get(k) or not re.fullmatch(r"[a-f0-9]{64}",str(scan.get(k)))
                for k in ("system_sha256","factory_sha256")) or
            scan.get("source_sha")!=report.get("source_sha") or
            scan.get("execution_control_image_sha256")!=report["image_sha256"] or
            not re.fullmatch(r"[a-f0-9]{64}",str(scan.get("image_sha256"))) or
            scan["image_sha256"]==report["image_sha256"] or
            scan.get("image_bytes")!=report["image_bytes"] or
            scan.get("staged_package_count")!=1 or scan.get("staged_package_path")!=path or
            scan.get("staged_package_identity",{}).get("name")!="com.android.runtime" or
            any(scan.get(k) is not True for k in ("original_execution_members_readback_verified",
                "package_readback_verified","control_disk_unchanged")) or
            any(scan.get(k) is not False for k in ("guest_mounted","apex_scan_verified",
                "apex_activated","safe_to_flash"))):
        raise ValueError("Same-head one-package readback evidence required")
    rows=scan["added_inode_labels"]
    if set(rows)!={directory,path}:
        raise ValueError("Unexpected runtime scan inode delta")
    lines=base.decode("ascii").splitlines()
    for p,mode in ((directory,0o755),(path,0o444)):
        row=rows[p]
        size=row.get("bytes",0)
        if (row.get("mode")!=mode or row.get("context")!="u:object_r:system_file:s0" or
                not re.fullmatch(r"[a-f0-9]{64}",str(row.get("xattr_sha256"))) or
                type(size) is not int or (p==directory and size!=0) or
                (p==path and (not 0<size<=16*1024**2 or
                 not re.fullmatch(r"[a-f0-9]{64}",str(row.get("sha256")))))):
            raise ValueError("Invalid runtime scan package inode")
        lines.append(f"{p} {row['context']} {size} {mode:04o}")
    if len({line.split()[0] for line in lines})!=len(lines):
        raise ValueError("Duplicate scan manifest path")
    total=sum(int(line.split()[2]) for line in lines)
    if total>48*1024**2:
        raise ValueError("Runtime scan exceeds guest read bound")
    raw=("\n".join(sorted(lines))+"\n").encode("ascii")
    if len(raw)>=16384:
        raise ValueError("Runtime scan manifest exceeds guest bound")
    return raw


def inspect_apexd_execution(log,report,scan=None):
    from r800_wear51_policy_boot import inspect_init_transition,TRANSITION_MARKERS
    from r800_qemu_user_init import EXPECTED,HEARTBEAT_PREFIX
    result=inspect_init_transition(log)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    manifest=(apexd_execution_policy_manifest(report) if scan is None else
              apexd_runtime_scan_manifest(report,scan)).decode("ascii").splitlines()
    mount=b"r800-apexd-exec: mount=PASS block-ro=1 backing-noexec=1 backing-nosuid=1 system-ro=1 system-nodev=1 same-inode=1"
    fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
    end=b"r800-apexd-exec: observation-complete enforcing=1"
    markers=[f"r800-init-policy: path={p} label=PASS bytes={s}".encode()
             for p,c,s,m in (r.split() for r in manifest)]
    total=sum(r["bytes"] for r in report["members"].values())
    member_count=28 if scan is None else 29
    if scan is not None:
        total+=scan["added_inode_labels"][scan["staged_package_path"]]["bytes"]
    markers.append(f"r800-init-policy: PASS labels={len(manifest)} files={member_count} bytes={total} domain=init enforcing=1".encode())
    events=[l for l in lines if l.startswith(b"r800-apexd-exec:")]
    if (len(events)!=4 or events[:2]!=[mount,fork] or events[-1]!=end or
            [l for l in lines if l.startswith(b"r800-init-policy:")]!=markers or
            not lines.index(EXPECTED.rstrip(b"\n"))<lines.index(mount)<lines.index(TRANSITION_MARKERS[0]) or
            not lines.index(TRANSITION_MARKERS[-1])<lines.index(markers[0])<lines.index(markers[-1])<
                lines.index(fork)<lines.index(events[2])<lines.index(end) or
            any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:lines.index(end)])):
        raise ValueError("Incomplete original apexd execution observation")
    match=re.fullmatch(rb"r800-apexd-exec: result ready=([01]) setup_errno=([0-9]+) exec_errno=([0-9]+) domain=([01]) exit=(-1|[0-9]+) signal=([0-9]+) timeout=([01])",events[2])
    if not match:
        raise ValueError("Malformed apexd execution result")
    ready,setup,err,domain,exit_code,signal,timeout=map(int,match.groups())
    if (domain and (not ready or setup or err) or
            (setup and ready) or (err and not ready) or (exit_code>=0 and signal) or
            (exit_code<0 and not signal) or (timeout and signal!=9)):
        raise ValueError("Contradictory apexd execution result")
    devices=[l for l in lines if l.startswith(b"r800-apexd-devices:")]
    nodes=b"r800-apexd-devices: nodes=PASS null=1 urandom=1"
    null=b"r800-apexd-devices: null-label=PASS mode=0666"
    if (len(devices)!=3 or devices[:2]!=[nodes,null] or
            not lines.index(mount)<lines.index(nodes)<lines.index(TRANSITION_MARKERS[0]) or
            not lines.index(markers[-1])<lines.index(null)<lines.index(fork)<lines.index(devices[2])<lines.index(end)):
        raise ValueError("Missing original-policy apexd device setup evidence")
    pid_match=re.fullmatch(rb"r800-apexd-devices: child-pid=([1-9][0-9]{0,8})",devices[2])
    if not pid_match or int(pid_match[1])<=1:
        raise ValueError("Invalid apexd child PID")
    pid=pid_match[1]
    window=lines[lines.index(markers[-1])+1:lines.index(end)]
    domain_audit=[l for l in window if l.startswith(b"audit: type=1400 ") and
        re.search(rb"\bpid="+pid+rb"\s+comm=\"apexd\"(?:\s|$)",l) and
        b"scontext=u:r:apexd:s0 " in l and b"permissive=0" in l]
    if domain_audit and (not ready or setup or err):
        raise ValueError("Contradictory apexd domain audit and exec status")
    observed_denials=[l.decode("utf-8","replace") for l in window
        if b"avc: " in l and (b"apexd" in l or b"linkerconfig" in l)][:64]
    progress=observe_apexd_bootstrap_progress(window,bool(ready),setup,err)
    return {**result,**progress,"policy_loaded":True,"enforcing_verified":True,
            "guest_canonical_label_count":len(manifest),"guest_member_count":member_count,
            "child_credentials_ready":bool(ready),"child_setup_errno":setup,"exec_errno":err,
            "apexd_domain_observed":bool(domain or domain_audit),
            "runtime_transition_verified":bool(domain or domain_audit),
            "domain_evidence_method":"kernel-avc-same-child" if domain_audit else "proc-attr" if domain else "not-observed",
            "domain_audit_observations":[l.decode("utf-8","replace") for l in domain_audit[:64]],
            "child_pid":int(pid),"null_device_label_verified":True,
            "stdio_replacement_ready":bool(ready),
            "exit_code":exit_code,"signal":signal,"timeout_killed":bool(timeout),
            "avc_observations":observed_denials,"original_exec_attempt_observed":bool(ready),
            "service_registered":False,
            "services_started":False,"apex_activated":False,"safe_to_flash":False}


def inspect_apexd_loop_transport(log):
    """Require actual registration before the original diagnostic replaces /dev."""
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[b"r800-apexd-loop: devtmpfs=PASS control=10:237 loop0=7:0 loop1=7:1",
             b"r800-apexd-loop: tmpfs=PASS loop-nodes-absent=1"]
    mount=b"r800-apexd-exec: mount=PASS block-ro=1 backing-noexec=1 backing-nosuid=1 system-ro=1 system-nodev=1 same-inode=1"
    fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
    if ([line for line in lines if line.startswith(b"r800-apexd-loop:")]!=markers or
            lines.count(mount)!=1 or lines.count(fork)!=1 or
            not lines.index(markers[0])<lines.index(mount)<lines.index(markers[1])<lines.index(fork)):
        raise ValueError("Incomplete loop registration and device transport observation")
    return {"loop_driver_registration_verified":True,"devtmpfs_loop_nodes_verified":True,
            "apexd_tmpfs_loop_nodes_absent_verified":True,"apexd_loop_access_verified":False,
            "loop_backing_attachment_verified":False}


def inspect_apexd_loop_restoration(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-apexd-loop-restore:")]
    fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
    if len(markers)!=1 or lines.count(fork)!=1:
        raise ValueError("Missing or repeated loop restoration observation")
    match=re.fullmatch(rb"r800-apexd-loop-restore: ueventd-exit=([0-9]{1,3}) enforcing=1",markers[0])
    after=b"r800-apexd-loop: tmpfs=PASS loop-nodes-absent=1"
    if (not match or lines.count(after)!=1 or
            not lines.index(after)<lines.index(markers[0])<lines.index(fork)):
        raise ValueError("Invalid loop restoration evidence order")
    rc=int(match[1])
    if rc not in (0,20,21,22,23,24,31,*range(40,44),*range(50,54),*range(60,64),*range(70,74)):
        raise ValueError("Unknown loop restoration outcome")
    return {"loop_ueventd_exit":rc,"loop_nodes_restored_verified":rc==0,
            "loop_node_creation_domain_verified":rc==0,
            "diagnostic_loop_node_dac_mode":"0600 root:root",
            "apexd_loop_access_verified":False,"loop_backing_attachment_verified":False}


def inspect_apexd_dm_transport(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-apexd-dm:")]
    before=b"r800-apexd-loop: devtmpfs=PASS control=10:237 loop0=7:0 loop1=7:1"
    after=b"r800-apexd-loop: tmpfs=PASS loop-nodes-absent=1"
    fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
    if len(markers)!=2 or any(lines.count(m)!=1 for m in (before,after,fork)):
        raise ValueError("Missing or repeated device mapper transport markers")
    match=re.fullmatch(rb"r800-apexd-dm: devtmpfs=PASS control=10:236 nodes=([123])",markers[0])
    if (not match or markers[1]!=b"r800-apexd-dm: tmpfs=PASS dm-nodes-absent=1 apex-root-absent=1" or
            not lines.index(before)<lines.index(markers[0])<lines.index(after)<lines.index(markers[1])<lines.index(fork)):
        raise ValueError("Invalid device mapper transport marker order")
    mask=int(match[1])
    return {"dm_driver_registration_verified":True,
            "dm_devtmpfs_paths":[p for bit,p in ((1,"/dev/mapper/control"),(2,"/dev/device-mapper")) if mask&bit],
            "dm_tmpfs_nodes_absent_verified":True,"apex_root_absent_verified":True,
            "device_mapper_runtime_verified":False,"dm_verity_runtime_verified":False}


def inspect_apexd_dm_restoration(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-apexd-dm-restore:")]
    loop=b"r800-apexd-loop-restore: ueventd-exit=0 enforcing=1"
    fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
    if len(markers)!=1 or lines.count(loop)!=1 or lines.count(fork)!=1:
        raise ValueError("Missing or repeated device mapper restoration evidence")
    match=re.fullmatch(rb"r800-apexd-dm-restore: ueventd-exit=([0-9]{1,3}) version-ok=([01]) version=([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4}) apex-root-absent=1 enforcing=1",markers[0])
    if not match or not lines.index(loop)<lines.index(markers[0])<lines.index(fork):
        raise ValueError("Invalid device mapper restoration evidence")
    rc,ok,major,minor,patch=map(int,match.groups())
    if rc not in (0,21,22,23,24,31,40,50,60,70) or (ok and (rc or major!=4)):
        raise ValueError("Inconsistent device mapper version outcome")
    return {"dm_ueventd_exit":rc,"dm_node_restored_verified":rc==0,
            "dm_version_ioctl_verified":bool(ok),"dm_version":[major,minor,patch] if ok else None,
            "device_mapper_runtime_verified":bool(ok),"dm_mapping_created_verified":False,
            "apex_root_absent_before_apexd_verified":True}


def inspect_apexd_apex_root(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-apexd-apex-root:")]
    fork=b"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap"
    end=b"r800-apexd-exec: observation-complete enforcing=1"
    if len(markers)!=2 or lines.count(fork)!=1 or lines.count(end)!=1:
        raise ValueError("Missing or repeated APEX root evidence")
    setup=re.fullmatch(rb"r800-apexd-apex-root: setup-exit=([0-7]) errno=([0-9]+) enforcing=1",markers[0])
    post=re.fullmatch(rb"r800-apexd-apex-root: post-root-label=([01]) child-state=([0-3]) errno=([0-9]+) enforcing=1",markers[1])
    if not setup or not post or not lines.index(markers[0])<lines.index(fork)<lines.index(end)<lines.index(markers[1]):
        raise ValueError("Invalid APEX root observation order")
    rc,err=map(int,setup.groups())
    root,state,post_err=map(int,post.groups())
    if (rc==0 and err or state in (1,2) and not root or state!=3 and post_err):
        raise ValueError("Contradictory APEX root observation")
    return {"apex_root_setup_exit":rc,"apex_root_setup_errno":err,
            "apex_root_prepared_verified":rc==0,
            "apex_root_label_after_apexd_verified":bool(root),
            "versioned_mountpoint_state":("absent","directory_same_fs","directory_different_fs","indeterminate")[state],
            "versioned_mountpoint_errno":post_err,
            "versioned_mountpoint_created_observed":rc==0 and state in (1,2),
            "runtime_apex_mount_verified":False}


def inspect_apexd_mount_readback(log,expected):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-apexd-mount-readback:")]
    end=b"r800-apexd-exec: observation-complete enforcing=1"
    if len(markers)!=6 or lines.count(end)!=1 or not lines.index(end)<lines.index(markers[0]):
        raise ValueError("Missing or repeated Runtime APEX readback evidence")
    mount=re.fullmatch(rb"r800-apexd-mount-readback: ext4=([01]) ro=([01]) loop=([01]) distinct=([01])",markers[0])
    if not mount or markers[-1]!=b"r800-apexd-mount-readback: complete enforcing=1":
        raise ValueError("Invalid Runtime APEX filesystem observation")
    names=("libc.so","libdl.so","libdl_android.so","libm.so")
    if set(expected)!=set(names):
        raise ValueError("Unexpected Runtime APEX reference members")
    fs=all(v==b"1" for v in mount.groups())
    rows={}
    for name,line in zip(names,markers[1:-1]):
        match=re.fullmatch(rb"r800-apexd-mount-readback: member="+re.escape(name.encode())+rb" equal=([01]) bytes=([0-9]+)",line)
        if not match:
            raise ValueError("Unexpected Runtime APEX member observation")
        equal,n=map(int,match.groups())
        if (equal and (not fs or n!=expected[name]["bytes"])) or (not equal and n):
            raise ValueError("Contradictory Runtime APEX member observation")
        rows[name]={"bytes":n,"equal":bool(equal),"reference_sha256":expected[name]["sha256"]}
    return {"mounted_ext4_observed":mount[1]==b"1","mounted_read_only_observed":mount[2]==b"1",
            "mounted_loop_device_observed":mount[3]==b"1","mounted_distinct_filesystem_observed":mount[4]==b"1",
            "runtime_apex_mount_verified":fs,"runtime_bionic_bytes_verified":fs and all(r["equal"] for r in rows.values()),
            "mounted_bionic_readback":rows,"dm_verity_runtime_verified":False}


def inspect_apexd_canonical_runtime(log,expected):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-apexd-canonical:")]
    end=b"r800-apexd-mount-readback: complete enforcing=1"
    if len(markers)!=4 or lines.count(end)!=1 or not lines.index(end)<lines.index(markers[0]):
        raise ValueError("Missing or repeated canonical Runtime evidence")
    alias=re.fullmatch(rb"r800-apexd-canonical: alias-same-inode=([01])",markers[0])
    if not alias or markers[-1]!=b"r800-apexd-canonical: complete enforcing=1":
        raise ValueError("Invalid canonical Runtime marker")
    same_root=alias[1]==b"1"
    names=("linker","linkerconfig")
    if set(expected)!=set(names):
        raise ValueError("Unexpected canonical Runtime references")
    members={}
    for name,line in zip(names,markers[1:3]):
        match=re.fullmatch(rb"r800-apexd-canonical: member="+re.escape(name.encode())+
            rb" arm32-dyn=([01]) same-inode=([01]) bytes=([0-9]+)",line)
        if not match:
            raise ValueError("Invalid canonical Runtime member")
        arm,same,n=map(int,match.groups())
        if (same and not same_root) or ((arm or same) and not n):
            raise ValueError("Contradictory canonical Runtime member")
        members[name]={"arm32_dyn_observed":bool(arm),"canonical_same_inode":bool(same),
                       "bytes":n,"original_size_matched":n==expected[name]["bytes"],
                       "original_sha256_reference":expected[name]["sha256"]}
    return {"canonical_runtime_alias_verified":same_root,
            "canonical_runtime_arm32_members_verified":same_root and all(
                m["arm32_dyn_observed"] and m["canonical_same_inode"] and m["original_size_matched"] for m in members.values()),
            "canonical_runtime_members":members,"runtime_linker_bytes_verified":False,
            "runtime_linker_executed":False,"linkerconfig_executed":False}


def experiment_apexd_execution(image,report,control,access,preflight,inventory,policy_root,inputs,scratch,source,scan=None,loop_build=None,loop_policy=None,dm_build=None,dm_policy=None,apex_root=False,mount_runtime=None,canonical_runtime=False):
    import tempfile,subprocess
    from r800_graphics_donor_binding import checkout_sha
    from r800_wear51_policy_boot import verified_blob
    from r800_qemu_selinux_transition import make_archive
    from r800_qemu_readonly_disks import command
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import observe_boot,kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_wear51_sm_disk_transport import verify_config
    from r800_wear51_sm_disk_policy import original_command
    from r800_wear51_sm_labeled_image import stream_sha256
    from r800_wear51_init_payload import INIT_LIST_CONFIG
    result={"status":"REVIEW_REQUIRED","source_sha":source,"policy_loaded":False,
            "enforcing_verified":False,"runtime_transition_verified":False,
            "apexd_main_executed_verified":False,"services_started":False,
            "apex_activated":False,"safe_to_flash":False}
    try:
        checkout_sha(source)
        manifest=(apexd_execution_policy_manifest(report) if scan is None else
                  apexd_runtime_scan_manifest(report,scan))
        if (any(r.get("source_sha")!=source or r.get("safe_to_flash") is not False
                for r in (report,control,access,preflight,inventory)) or
                report["factory_sha256"]!=inventory["factory_sha256"] or
                report["control_image_sha256"]!=control["image_sha256"] or
                access["image_sha256"]!=control["image_sha256"] or
                preflight["image_sha256"]!=control["image_sha256"] or
                access["status"]!="VIRT_WEAR51_APEX_BOOTSTRAP_ENFORCING_ACCESS_ONLY" or
                access["enforcing_verified"] is not True or access["disk_hash_unchanged"] is not True or
                preflight["status"]!="ORIGINAL_APEX_BOOTSTRAP_EXECUTION_PREFLIGHT_ONLY" or
                preflight["original_bootstrap_service"]["declaration"]!="service apexd-bootstrap /system/bin/apexd --bootstrap" or
                not any(t["source"]=="init" and t["executable"]=="apexd_exec" and
                        t["target"]=="apexd" and t["direct_transition_observed"] is True for t in preflight["transitions"])):
            raise ValueError("Same-head original bootstrap controls required")
        image,policy_root,inputs,scratch=map(Path,(image,policy_root,inputs,scratch))
        pin=(report if scan is None else scan)["image_sha256"]
        def verify_disk():
            if (not re.fullmatch(r"[a-f0-9]{64}",pin) or image.is_symlink() or
                    not image.is_file() or image.resolve()!=image.absolute() or
                    image.stat().st_size!=128*1024**2):
                raise ValueError("Invalid private apexd execution image")
            with image.open("rb") as stream:
                if stream_sha256(stream)!=pin:
                    raise ValueError("Execution disk identity mismatch")
        verify_disk()
        policy=verified_blob(inventory,policy_root)
        if sha(policy)!=access["policy_sha256"] or sha(policy)!=preflight["policy_sha256"]:
            raise ValueError("Original policy identity mismatch")
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        if access["kernel_sha256"]!=kpin or access["config_sha256"]!=cfg["config_sha256"]:
            raise ValueError("Different execution control kernel")
        if loop_build is not None:
            from r800_qemu_virt_contract import inspect
            if (scan is None or loop_build.get("status")!="VIRT_LOOP_KERNEL_COMPILE_AND_GENERIC_BASELINE_ONLY" or
                    loop_build.get("source_sha")!=source or loop_build.get("safe_to_flash") is not False or
                    loop_build.get("control")!=cfg):
                raise ValueError("Same-head loop build and original scan required")
            old_pin=kpin
            kernel=inputs/"loop-kernel/arch/arm64/boot/Image"
            kpin=verify_baseline(inputs/"loop-baseline.json",kernel)
            cfg=read_bounded_json(inputs/"loop-kernel/virt-config-evidence.json")
            raw=(inputs/"loop-kernel/.config").read_bytes()
            effective=inspect(raw.decode(),"/scratch/baseline-init/initramfs.list","compat-policy-block-loop")
            if (cfg!=loop_build.get("variant") or cfg.get("compiled_kernel_sha256")!=kpin or
                    kpin==old_pin or cfg.get("diagnostic_trace_only") is not False or
                    any(cfg.get(k)!=v for k,v in effective.items())):
                raise ValueError("Loop variant effective config or kernel differs from build evidence")
        if loop_policy is not None:
            from r800_wear51_policy_boot import verified_console_context
            expected={"/dev":"u:object_r:device:s0","/dev/block":"u:object_r:block_device:s0",
                      "/dev/loop-control":"u:object_r:loop_control_device:s0",
                      "/dev/block/loop0":"u:object_r:loop_device:s0","/dev/block/loop1":"u:object_r:loop_device:s0"}
            if (loop_build is None or loop_policy.get("status")!="ORIGINAL_APEX_LOOP_NODE_POLICY_PREFLIGHT_ONLY" or
                    loop_policy.get("source_sha")!=source or loop_policy.get("safe_to_flash") is not False or
                    loop_policy.get("policy_sha256")!=sha(policy) or loop_policy.get("platform_labels")!=expected or
                    loop_policy.get("platform_file_contexts_sha256")!=verified_console_context(inventory,policy_root)["platform_file_contexts_sha256"]):
                raise ValueError("Same-head original loop node labels and policy required")
            observed={(r["path"],r["source"],r["permission"]) for r in loop_policy["checks"]
                      if r["unconditional_rule_observed"] is True}
            if not {(p,"ueventd","create") for p in expected if p!="/dev"}<=observed:
                raise ValueError("Original ueventd creation rules missing")
        if dm_build is not None:
            if (loop_policy is None or loop_build is None or
                    dm_build.get("status")!="VIRT_LOOP_DM_KERNEL_COMPILE_AND_GENERIC_BASELINE_ONLY" or
                    dm_build.get("source_sha")!=source or dm_build.get("safe_to_flash") is not False or
                    dm_build.get("control")!=cfg):
                raise ValueError("Same-head loop and device mapper baseline required")
            dm_control_pin=kpin
            kernel=inputs/"loop-dm-kernel/arch/arm64/boot/Image"
            kpin=verify_baseline(inputs/"loop-dm-baseline.json",kernel)
            cfg=read_bounded_json(inputs/"loop-dm-kernel/virt-config-evidence.json")
            raw=(inputs/"loop-dm-kernel/.config").read_bytes()
            effective=inspect(raw.decode(),"/scratch/baseline-init/initramfs.list","compat-policy-block-loop-dm")
            if (cfg!=dm_build.get("variant") or cfg.get("compiled_kernel_sha256")!=kpin or
                    kpin==dm_control_pin or cfg.get("diagnostic_trace_only") is not False or
                    any(cfg.get(k)!=v for k,v in effective.items())):
                raise ValueError("Device mapper variant effective config or kernel differs from build evidence")
        if dm_policy is not None:
            if (dm_build is None or dm_policy.get("status")!="ORIGINAL_DM_AND_APEX_MOUNTPOINT_POLICY_PREFLIGHT_ONLY" or
                    dm_policy.get("source_sha")!=source or dm_policy.get("safe_to_flash") is not False or
                    dm_policy.get("policy_sha256")!=sha(policy) or
                    dm_policy.get("platform_file_contexts_sha256")!=verified_console_context(inventory,policy_root)["platform_file_contexts_sha256"] or
                    dm_policy.get("platform_labels",{}).get("/dev/device-mapper")!="u:object_r:dm_device:s0"):
                raise ValueError("Same-head original device mapper policy required")
            observed={(r["path"],r["source"],r["permission"]) for r in dm_policy["checks"]
                      if r["unconditional_rule_observed"] is True}
            required={("/dev/device-mapper","ueventd","create"),
                      *(("/dev/device-mapper","init",p) for p in ("open","read","write","ioctl"))}
            if not required<=observed:
                raise ValueError("Original device mapper creation or ioctl rules missing")
        if apex_root:
            if (dm_policy is None or dm_policy.get("platform_labels",{}).get("/apex")!="u:object_r:apex_mnt_dir:s0"
                    or dm_policy.get("dynamic_mountpoint_creation_label_verified") is not False
                    or not {("/apex","init",p) for p in ("create","relabelto","mounton")}<=observed):
                raise ValueError("Original APEX root policy preflight required")
        if mount_runtime is not None:
            if not apex_root or mount_runtime.get("source_sha")!=source or mount_runtime.get("safe_to_flash") is not False or mount_runtime.get("system_sha256")!=report["system_sha256"]:
                raise ValueError("Same-head original Runtime inventory required")
            module=mount_runtime["modules"]["com.android.runtime"]
            if module["package_sha256"]!=scan["added_inode_labels"][scan["staged_package_path"]]["sha256"]:
                raise ValueError("Runtime package reference mismatch")
            expected={}
            for name in ("libc.so","libdl.so","libdl_android.so","libm.so"):
                member=module["members"]["/lib/bionic/"+name]
                reference=report["members"]["/system/lib/bootstrap/"+name]
                if member["status"]!="OBSERVED" or member["abi"]!="arm" or any(member[k]!=reference[k] for k in ("bytes","sha256")):
                    raise ValueError("Runtime bootstrap reference differs: "+name)
                expected[name]={k:member[k] for k in ("bytes","sha256")}
        if canonical_runtime:
            if mount_runtime is None:
                raise ValueError("Canonical Runtime requires original mounted-member references")
            canonical_expected={}
            for name in ("linker","linkerconfig"):
                member=module["members"]["/bin/"+name]
                if (member.get("status")!="OBSERVED" or member.get("abi")!="arm" or
                        member.get("elf_type")!="ET_DYN" or not 0<member["bytes"]<=16*1024*1024 or
                        not re.fullmatch(r"[a-f0-9]{64}",member["sha256"])):
                    raise ValueError("Invalid original Runtime executable reference: "+name)
                canonical_expected[name]={k:member[k] for k in ("bytes","sha256")}
        config=INIT_LIST_CONFIG.encode("ascii")
        if sha(config)!=control["bootstrap_linker_list"]["config_sha256"]:
            raise ValueError("Different diagnostic linker config")
        pid1=inputs/("policy-pid1-apexd-canonical-runtime" if canonical_runtime else
                     "policy-pid1-apexd-mount-readback" if mount_runtime is not None else
                     "policy-pid1-apexd-apex-root" if apex_root else
                     "policy-pid1-apexd-dm-restore" if dm_policy is not None else
                     "policy-pid1-apexd-dm-probe" if dm_build is not None else
                     "policy-pid1-apexd-loop-restore" if loop_policy is not None else
                     "policy-pid1-apexd-loop" if loop_build is not None else "policy-pid1-apexd-exec")
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,
            {"galwear-init-policy.list":manifest,"linkerconfig/ld.config.txt":config})
        with tempfile.TemporaryDirectory(prefix="wear51-apexd-exec-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"policy.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          init_sha256=init_sha,archive_sha256=sha(archive),policy_sha256=sha(policy),
                          synthetic_linker_config_sha256=sha(config),guest_launch_attempted=True)
            try:
                live=observe_boot(original_command(command(kernel,cpio,[{"name":"apexd_exec","path":image}])),log)
                markers=inspect_apexd_execution(log.read_bytes(),report,scan)
                if loop_build is not None:
                    markers.update(inspect_apexd_loop_transport(log.read_bytes()))
                if loop_policy is not None:
                    markers.update(inspect_apexd_loop_restoration(log.read_bytes()))
                if dm_build is not None:
                    markers.update(inspect_apexd_dm_transport(log.read_bytes()))
                if dm_policy is not None:
                    markers.update(inspect_apexd_dm_restoration(log.read_bytes()))
                if apex_root:
                    markers.update(inspect_apexd_apex_root(log.read_bytes()))
                if mount_runtime is not None:
                    markers.update(inspect_apexd_mount_readback(log.read_bytes(),expected))
                if canonical_runtime:
                    markers.update(inspect_apexd_canonical_runtime(log.read_bytes(),canonical_expected))
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk()
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or verified_blob(inventory,policy_root)!=policy:
                raise ValueError("Original execution inputs changed")
            checkout_sha(source)
            result.update(live,**markers,status=("VIRT_WEAR51_APEXD_EXECUTION_OBSERVATION_ONLY" if scan is None
                          else "VIRT_WEAR51_APEXD_RUNTIME_SCAN_OBSERVATION_ONLY"))
            if scan is not None:
                result.update(execution_control_image_sha256=report["image_sha256"],
                              staged_package_path=scan["staged_package_path"],
                              runtime_package_scan_verified=(markers["apexd_main_executed_verified"] and
                                  markers["runtime_transition_verified"] and markers["apex_scan_complete_observed"] and
                                  markers["preinstalled_apex_count_observed"]==1 and
                                  "/system/apex" not in markers["original_scan_missing_roots"]))
            if loop_build is not None:
                result.update(status="VIRT_WEAR51_APEXD_LOOP_TRANSPORT_OBSERVATION_ONLY",
                              loop_control_kernel_sha256=old_pin)
            if loop_policy is not None:
                result.update(status="VIRT_WEAR51_APEXD_LOOP_RESTORE_OBSERVATION_ONLY",
                              original_loop_node_labels=loop_policy["platform_labels"])
            if dm_build is not None:
                result.update(status="VIRT_WEAR51_APEXD_DM_TRANSPORT_OBSERVATION_ONLY",
                              dm_control_kernel_sha256=dm_control_pin)
            if dm_policy is not None:
                result.update(status="VIRT_WEAR51_APEXD_DM_RESTORE_OBSERVATION_ONLY",
                              original_dm_node_label=dm_policy["platform_labels"]["/dev/device-mapper"])
            if apex_root:
                result.update(status="VIRT_WEAR51_APEXD_APEX_ROOT_OBSERVATION_ONLY",
                              original_apex_root_label=dm_policy["platform_labels"]["/apex"])
            if mount_runtime is not None:
                result.update(status="VIRT_WEAR51_APEXD_MOUNT_READBACK_OBSERVATION_ONLY",
                              runtime_package_sha256=module["package_sha256"],
                              runtime_payload_sha256=module["package"]["payload_sha256"])
            if canonical_runtime:
                result.update(status="VIRT_WEAR51_APEXD_CANONICAL_RUNTIME_OBSERVATION_ONLY")
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result


def stage_apexd_runtime_scan_disk(system_image,execution_image,execution,runtime,output,source):
    """Add exactly one original packaged Runtime APEX to an independent diagnostic disk."""
    import os,shutil,subprocess,tempfile
    from r800_graphics_donor_binding import checkout_sha
    from r800_wear51_sm_labeled_image import stream_sha256,inspect_ext4_features
    from r800_android_runtime_extract import MAX_APEX
    checkout_sha(source)
    if (execution["source_sha"]!=source or runtime["source_sha"]!=source or
            execution["system_sha256"]!=runtime["system_sha256"] or
            execution["status"]!="PRIVATE_APEXD_EXECUTION_EXT4_READBACK_ONLY" or
            execution["safe_to_flash"] is not False or runtime["safe_to_flash"] is not False or
            execution["guest_mounted"] is not False or execution["member_count"]!=28 or
            execution["all_member_bytes_readback_verified"] is not True or
            execution["all_inode_labels_readback_verified"] is not True):
        raise ValueError("Same-head private execution disk and Runtime evidence required")
    module=runtime["modules"]["com.android.runtime"]
    package=module["package"]
    path="/system/apex/com.android.runtime.apex"
    if (module["status"]!="SELECTED_APEX_MEMBERS_STATIC_ONLY" or
            package["package_path"]!=path or package["identity"]["name"]!="com.android.runtime" or
            module["container"]["container_sha256"]!=module["package_sha256"] or
            package["package_sha256"]!=module["package_sha256"] or
            module["container"]["layout"]!="DIRECT_OR_UNRECOGNIZED" or
            package["activation_verified"] is not False):
        raise ValueError("Exact direct original Runtime APEX required")
    system_image,execution_image,output=map(Path,(system_image,execution_image,output))
    if os.geteuid()==0 or re.search(r'[\s"\\]',str(output)):
        raise ValueError("Private non-root package staging required")
    def verify(path,pin,size=None):
        if (path.is_symlink() or not path.is_file() or path.resolve()!=path.absolute() or
                (size is not None and path.stat().st_size!=size)):
            raise ValueError("Invalid private package scan input")
        with path.open("rb") as stream:
            if stream_sha256(stream)!=pin:
                raise ValueError("Package scan input identity mismatch")
    verify(system_image,execution["system_sha256"])
    verify(execution_image,execution["image_sha256"],128*1024**2)
    tools={n:shutil.which(n) for n in ("debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()):
        raise ValueError("EXT4 tools required")
    tool=tools["debugfs"]
    output.mkdir(mode=0o700,exist_ok=False)
    disk=output/"apexd-runtime-scan.ext4"
    with tempfile.TemporaryDirectory(prefix="runtime-scan-",dir=output) as tmp:
        work=Path(tmp)
        if any(exact_inode(tool,system_image,p).get("type")!="directory"
               for p in ("/system","/system/apex")):
            raise ValueError("Original package parent must be a direct directory")
        listing=list_directory(tool,system_image,"/system/apex")
        if listing["status"]!="DIRECTORY_OBSERVED" or len(listing["entries"])>256:
            raise ValueError("Original System APEX directory review required")
        candidates={n:e for n,e in sorted(listing["entries"].items())
                    if n.endswith((".apex",".capex"))}
        if any(not re.fullmatch(r"[A-Za-z0-9_.+-]+[.](?:apex|capex)",n) for n in candidates):
            raise ValueError("Unexpected original APEX candidate name")
        original=exact_inode(tool,system_image,path)
        if original.get("type")!="regular" or original["bytes"]!=module["package_bytes"]:
            raise ValueError("Original Runtime package inode mismatch")
        raw=ext4_member(tool,system_image,path,MAX_APEX,work)
        if raw is None or len(raw)!=module["package_bytes"] or sha(raw)!=module["package_sha256"]:
            raise ValueError("Original Runtime package digest mismatch")
        rows={}
        commands=["mkdir /system/apex"]
        blob=work/"runtime.apex"
        blob.write_bytes(raw)
        commands.append(f"write {blob} {path}")
        for i,(p,kind,mode) in enumerate((("/system/apex",stat.S_IFDIR,0o755),(path,stat.S_IFREG,0o444))):
            context,label=read_original_xattr(tool,system_image,p,kind,work)
            attr=work/f"label-{i}"
            attr.write_bytes(label)
            commands.extend((f"ea_set -f {attr} {p} security.selinux",
                f"set_inode_field {p} uid 0",f"set_inode_field {p} gid 0",
                f"set_inode_field {p} mode 0{kind|mode:o}"))
            rows[p]={"context":context,"xattr_sha256":sha(label),"mode":mode}
        rows[path].update(bytes=len(raw),sha256=sha(raw))
        shutil.copyfile(execution_image,disk)
        disk.chmod(0o600)
        if exact_inode(tool,disk,"/system/apex")["status"]!="ABSENT_AT_SELECTED_PATH":
            raise ValueError("Expected distinct empty-scan control image")
        def call(name,*args):
            return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
        plan=work/"commands"
        plan.write_text("\n".join(commands)+"\n")
        call("debugfs","-w","-f",plan,disk)
        call("e2fsck","-f","-n",disk)
        features=inspect_ext4_features(call("dumpe2fs","-h",disk).stdout.decode("ascii"))
        for p,row in rows.items():
            kind=stat.S_IFREG if p==path else stat.S_IFDIR
            context,label=read_original_xattr(tool,disk,p,kind,work)
            info=call("debugfs","-R","stat "+p,disk).stdout.decode("ascii")
            if (context!=row["context"] or sha(label)!=row["xattr_sha256"] or
                    not re.search(r"Mode:\s+0*"+format(row["mode"],"o")+r"(?:\s|$)",info) or
                    not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info)):
                raise ValueError("Runtime scan package metadata mismatch")
        actual=ext4_member(tool,disk,path,MAX_APEX,work)
        if actual!=raw:
            raise ValueError("Runtime scan package readback mismatch")
        for p,row in execution["members"].items():
            data=ext4_member(tool,disk,p,MAX_BINARY,work)
            context,label=read_original_xattr(tool,disk,p,stat.S_IFREG,work)
            verify_bootstrap_member(row,data,context,label)
        for p,row in execution["source_inode_labels"].items():
            if p in execution["members"]:
                continue
            context,label=read_original_xattr(tool,disk,p,stat.S_IFDIR,work)
            if context!=row["context"] or sha(label)!=row["xattr_sha256"]:
                raise ValueError("Original execution directory changed")
        if set(list_directory(tool,disk,"/system/apex")["entries"])-{".",".."}!={path.rsplit("/",1)[-1]}:
            raise ValueError("Unexpected scan package directory contents")
        verify(system_image,execution["system_sha256"])
        verify(execution_image,execution["image_sha256"],128*1024**2)
    disk.chmod(0o400)
    with disk.open("rb") as stream:
        pin=stream_sha256(stream)
    checkout_sha(source)
    return {"status":"PRIVATE_APEXD_RUNTIME_PACKAGE_SCAN_DISK_READBACK_ONLY",
            "source_sha":source,"system_sha256":execution["system_sha256"],
            "factory_sha256":execution["factory_sha256"],"execution_control_image_sha256":execution["image_sha256"],
            "image_sha256":pin,"image_bytes":disk.stat().st_size,
            "original_system_apex_candidates":candidates,"staged_package_count":1,
            "staged_package_path":path,"staged_package_identity":package["identity"],
            "added_inode_labels":rows,"ext4_features":features,
            "original_execution_members_readback_verified":True,"package_readback_verified":True,
            "control_disk_unchanged":True,"guest_mounted":False,
            "apex_scan_verified":False,"apex_activated":False,"safe_to_flash":False}
