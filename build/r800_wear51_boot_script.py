#!/usr/bin/env python3
"""Private intake of the exact donor init.rc, not a parser or boot experiment."""
import os
from pathlib import Path
import re
import stat

from r800_graphics_donor_binding import checkout_sha
from r800_wear51_sm_labeled_image import sha, read_original_xattr
from r800_framework_inventory import ext4_member

BOOT_RC="/system/etc/init/hw/init.rc"
MAX_RC=512*1024
BOOT_DIRS={"/system/etc":"etc.xattr","/system/etc/init":"init-dir.xattr",
           "/system/etc/init/hw":"hw.xattr"}
PIN=re.compile(r"[0-9a-f]{64}")
PATH=re.compile(r"/(?:[A-Za-z0-9_.@+-]+/)*[A-Za-z0-9_.@+-]+")


def literal_path(token):
    return bool(PATH.fullmatch(token) and
                not any(p in (".","..") for p in token.split("/")))


def lexical_hints(raw):
    """Report only simple single-line literal directives; never expand or execute."""
    if not isinstance(raw,bytes) or not 0<len(raw)<=MAX_RC or b"\0" in raw:
        raise ValueError("Invalid original boot script bytes")
    lines=raw.decode("utf-8").splitlines()
    if len(lines)>8192 or any(len(x)>8192 for x in lines):
        raise ValueError("Boot script lexical budget exceeded")
    imports,services=[],[]
    unresolved_imports=0
    unresolved_templates=[]
    continued=False
    for line in lines:
        previous=continued
        continued=line.rstrip().endswith("\\")
        if previous or not line or line[0].isspace() or line.startswith("#"):
            continue
        tokens=line.split()
        if not tokens:
            continue
        if tokens[0]=="import":
            if not continued and len(tokens)==2 and literal_path(tokens[1]):
                imports.append(tokens[1])
            else:
                unresolved_imports+=1
                if not continued and len(tokens)==2 and len(tokens[1])<=512 and re.fullmatch(r"/[A-Za-z0-9_./@+${}:-]+",tokens[1]):
                    unresolved_templates.append(tokens[1])
        elif tokens[0]=="service" and not continued and len(tokens)>=3:
            if re.fullmatch(r"[A-Za-z0-9_.@+-]{1,128}",tokens[1]) and literal_path(tokens[2]):
                services.append({"name":tokens[1],"executable":tokens[2]})
        if len(imports)+len(services)+unresolved_imports>512:
            raise ValueError("Boot script directive budget exceeded")
    return {"literal_import_candidates":imports,"unresolved_import_directive_count":unresolved_imports,
            "unresolved_single_token_import_candidates":unresolved_templates,
            "literal_service_executable_candidates":services,"lexical_hints_only":True,
            "import_closure_verified":False,"android_init_parser_verified":False}


def stage_original_boot_script(tool,image,scratch,output,source,system_pin,factory_pin):
    """Caller owns the private hash-verified system snapshot and rechecks its digest."""
    checkout_sha(source)
    if os.geteuid()==0 or not PIN.fullmatch(system_pin) or not PIN.fullmatch(factory_pin):
        raise ValueError("Non-root private donor intake and SHA-256 pins required")
    root=Path(output)
    if root.parent.is_symlink() or not root.parent.is_dir() or root.parent.stat().st_mode&0o077:
        raise ValueError("Private workspace required")
    raw=ext4_member(tool,image,BOOT_RC,MAX_RC,scratch)
    if raw is None:
        raise ValueError("Exact original init.rc not found")
    hints=lexical_hints(raw)
    context,label=read_original_xattr(tool,image,BOOT_RC,stat.S_IFREG,scratch)
    if not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or label.rstrip(b"\0").decode("ascii")!=context:
        raise ValueError("Original boot script SELinux context mismatch")
    dirs={}
    files={"init.rc":raw,"init.rc.xattr":label}
    for path,name in BOOT_DIRS.items():
        ctx,xattr=read_original_xattr(tool,image,path,stat.S_IFDIR,scratch)
        if not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",ctx) or xattr.rstrip(b"\0").decode("ascii")!=ctx:
            raise ValueError("Original boot script parent context mismatch: "+path)
        dirs[path]={"context":ctx,"xattr_sha256":sha(xattr)}
        files[name]=xattr
    root.mkdir(mode=0o700,exist_ok=False)
    for name,data in files.items():
        target=root/name
        with target.open("xb") as out:
            out.write(data)
        target.chmod(0o400)
        if target.read_bytes()!=data:
            raise ValueError("Private original boot script readback mismatch")
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_BOOT_SCRIPT_INTAKE_ONLY",
            "source_sha":source,"system_sha256":system_pin,"factory_sha256":factory_pin,
            "source_path":BOOT_RC,"bytes":len(raw),"sha256":sha(raw),"context":context,
            "xattr_sha256":sha(label),"parent_inode_labels":dirs,"private_readback_verified":True,**hints,
            "original_boot_script_parsed_verified":False,"property_service_ready_verified":False,
            "hardware_tested":False,"safe_to_flash":False}


def boot_script_entries(report,root,bootstrap):
    """Fixed-path staging plan, bound to the same original system and checkout."""
    from r800_wear51_boot_defaults import read_private
    root=Path(root)
    if (root.is_symlink() or not root.is_dir() or root.stat().st_mode&0o077 or
            report["status"]!="PRIVATE_ORIGINAL_BOOT_SCRIPT_INTAKE_ONLY" or
            report["source_path"]!=BOOT_RC or report["private_readback_verified"] is not True or
            report["original_boot_script_parsed_verified"] is not False or report["safe_to_flash"] is not False or
            any(report[k]!=bootstrap[k] for k in ("source_sha","system_sha256","factory_sha256")) or
            set(report["parent_inode_labels"])!=set(BOOT_DIRS) or
            {p.name for p in root.iterdir()}!={"init.rc","init.rc.xattr",*BOOT_DIRS.values()}):
        raise ValueError("Same-head original boot script intake required")
    if type(report["bytes"]) is not int or not 0<report["bytes"]<=MAX_RC:
        raise ValueError("Original boot script size outside budget")
    raw=read_private(root,"init.rc",report["sha256"],report["bytes"],limit=MAX_RC)
    lexical_hints(raw)
    entries={BOOT_RC:{"bytes":report["bytes"],"sha256":report["sha256"],"mode":0o444,
                      "context":report["context"],"xattr_sha256":report["xattr_sha256"],
                      "private_file":"init.rc","private_xattr":"init.rc.xattr"}}
    for path,name in BOOT_DIRS.items():
        row=report["parent_inode_labels"][path]
        entries[path]={"bytes":0,"mode":0o755,"context":row["context"],
                       "xattr_sha256":row["xattr_sha256"],"private_xattr":name}
    for path,row in entries.items():
        label=read_private(root,row["private_xattr"],row["xattr_sha256"],limit=256)
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or
                label.rstrip(b"\0").decode("ascii")!=row["context"]):
            raise ValueError("Original boot script label identity mismatch: "+path)
    return entries


def boot_script_manifest(bootstrap,derived,baseline,report,root):
    """Extend the validated baseline by exactly the privately retained script and parents."""
    from r800_wear51_boot_defaults import defaults_manifest
    base_manifest=defaults_manifest(bootstrap,baseline)
    extra=boot_script_entries(report,root,bootstrap)
    if set(extra)&set(baseline["source_inode_labels"]):
        raise ValueError("Boot script overlaps baseline")
    expected_members={**baseline["members"],**{
        k:{field:v[field] for field in ("sha256","bytes","mode")}
        for k,v in extra.items() if v["bytes"]}}
    expected_labels={**baseline["source_inode_labels"],**{
        k:{field:v[field] for field in ("context","xattr_sha256")} for k,v in extra.items()}}
    if (derived["status"]!="PRIVATE_ORIGINAL_INIT_BOOT_SCRIPT_EXT4_READBACK_ONLY" or
            any(derived[k]!=baseline[k] for k in ("source_sha","factory_sha256","base_image_sha256","image_bytes")) or
            not PIN.fullmatch(derived["image_sha256"]) or derived["image_sha256"]==baseline["image_sha256"] or
            derived["members"]!=expected_members or derived["source_inode_labels"]!=expected_labels or
            derived["added_paths"]!=sorted(set(baseline["added_paths"])|set(extra)) or
            derived["boot_script_sha256"]!=report["sha256"] or
            any(derived.get(k) is not True for k in ("base_image_unchanged",
                "all_original_members_readback_verified","original_boot_script_disk_readback_verified",
                "minimal_control_disk_unchanged")) or
            any(derived.get(k) is not False for k in ("android_init_started","safe_to_flash",
                "original_boot_script_parsed_verified","property_service_ready_verified"))):
        raise ValueError("Original boot script disk differs from fixed extension")
    additions=[f"{path} {row['context']} {row['bytes']} {row['mode']:04o}".encode("ascii")
               for path,row in extra.items()]
    lines=sorted(base_manifest.splitlines()+additions)
    result=b"\n".join(lines)+b"\n"
    if (len(result)>=16384 or len(lines)>256 or
            sum(row["bytes"] for row in expected_members.values())>48*1024**2):
        raise ValueError("Boot script guest manifest exceeds diagnostic budget")
    return result


SYSTEM_DIRECT_IMPORTS={
    "/system/etc/init/hw/init.usb.rc":"init.usb.rc",
    "/system/etc/init/hw/init.usb.configfs.rc":"init.usb.configfs.rc",
}
ROOT_IMPORT="/init.environ.rc"


def stage_direct_boot_imports(tool,image,scratch,output,source,system_pin,factory_pin,main,main_root):
    """Retain exact direct system imports only, never expand properties or run rc."""
    from r800_wear51_boot_defaults import read_private
    checkout_sha(source)
    if os.geteuid()==0 or not PIN.fullmatch(system_pin) or not PIN.fullmatch(factory_pin):
        raise ValueError("Non-root private import intake and exact donor pins required")
    root=Path(output)
    if root.parent.is_symlink() or not root.parent.is_dir() or root.parent.stat().st_mode&0o077:
        raise ValueError("Private import workspace required")
    if (main["status"]!="PRIVATE_ORIGINAL_BOOT_SCRIPT_INTAKE_ONLY" or
            main["source_sha"]!=source or main["system_sha256"]!=system_pin or
            main["factory_sha256"]!=factory_pin or main["source_path"]!=BOOT_RC):
        raise ValueError("Matching original boot script required")
    boot_script_entries(main,main_root,main)
    main_raw=read_private(main_root,"init.rc",main["sha256"],main["bytes"],limit=MAX_RC)
    hints=lexical_hints(main_raw)
    candidates=hints["literal_import_candidates"]
    if (candidates!=main["literal_import_candidates"] or
            hints["unresolved_import_directive_count"]!=main["unresolved_import_directive_count"] or
            len(candidates)!=len(set(candidates)) or set(candidates)!=set(SYSTEM_DIRECT_IMPORTS)|{ROOT_IMPORT}):
        raise ValueError("Unexpected direct boot import plan")
    files,rows={},{}
    for path,name in sorted(SYSTEM_DIRECT_IMPORTS.items()):
        raw=ext4_member(tool,image,path,MAX_RC,scratch)
        if raw is None:
            raise ValueError("Exact direct system import missing: "+path)
        context,label=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or
                label.rstrip(b"\0").decode("ascii")!=context):
            raise ValueError("Original import context mismatch: "+path)
        files[name]=raw
        files[name+".xattr"]=label
        rows[path]={"bytes":len(raw),"sha256":sha(raw),"context":context,"xattr_sha256":sha(label),
                    **lexical_hints(raw)}
    root.mkdir(mode=0o700,exist_ok=False)
    for name,data in files.items():
        target=root/name
        with target.open("xb") as out:
            out.write(data)
        target.chmod(0o400)
        if target.read_bytes()!=data:
            raise ValueError("Private direct import readback mismatch")
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_DIRECT_SYSTEM_RC_IMPORTS_ONLY",
            "source_sha":source,"system_sha256":system_pin,"factory_sha256":factory_pin,
            "main_rc_sha256":main["sha256"],"members":rows,"private_readback_verified":True,
            "root_import_deferred":[ROOT_IMPORT],
            "main_unresolved_import_directive_count":hints["unresolved_import_directive_count"],
            "main_unresolved_single_token_import_candidates":hints["unresolved_single_token_import_candidates"],
            "import_closure_verified":False,"original_boot_script_parsed_verified":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


def direct_import_entries(report,root,main,bootstrap):
    """Fixed, independently verified extension; no root or property expansion."""
    from r800_wear51_boot_defaults import read_private
    root=Path(root)
    if (root.is_symlink() or not root.is_dir() or root.stat().st_mode&0o077 or
            report["status"]!="PRIVATE_ORIGINAL_DIRECT_SYSTEM_RC_IMPORTS_ONLY" or
            any(report[k]!=bootstrap[k] or report[k]!=main[k]
                for k in ("source_sha","system_sha256","factory_sha256")) or
            report["main_rc_sha256"]!=main["sha256"] or
            report["root_import_deferred"]!=[ROOT_IMPORT] or
            report["main_unresolved_import_directive_count"]!=main["unresolved_import_directive_count"] or
            report["main_unresolved_single_token_import_candidates"]!=main["unresolved_single_token_import_candidates"] or
            report["private_readback_verified"] is not True or
            any(report.get(k) is not False for k in ("import_closure_verified",
                "original_boot_script_parsed_verified","property_service_ready_verified","safe_to_flash")) or
            set(report["members"])!=set(SYSTEM_DIRECT_IMPORTS) or
            {p.name for p in root.iterdir()}!={name+suffix for name in SYSTEM_DIRECT_IMPORTS.values()
                                                for suffix in ("",".xattr")}):
        raise ValueError("Same-head original direct imports required")
    entries={}
    for path,name in SYSTEM_DIRECT_IMPORTS.items():
        row=report["members"][path]
        if type(row["bytes"]) is not int or not 0<row["bytes"]<=MAX_RC:
            raise ValueError("Direct import size outside budget")
        raw=read_private(root,name,row["sha256"],row["bytes"],limit=MAX_RC)
        hints=lexical_hints(raw)
        if any(row.get(k)!=v for k,v in hints.items()):
            raise ValueError("Direct import lexical hints differ from original")
        label=read_private(root,name+".xattr",row["xattr_sha256"],limit=256)
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or
                label.rstrip(b"\0").decode("ascii")!=row["context"]):
            raise ValueError("Direct import label mismatch: "+path)
        entries[path]={**{k:row[k] for k in ("bytes","sha256","context","xattr_sha256")},
                       "mode":0o444,"private_file":name,"private_xattr":name+".xattr"}
    return entries


ROOT_ENV_CANDIDATES=(
    "/init.environ.rc",
    "/system/etc/init/hw/init.environ.rc",
    "/system/etc/init/init.environ.rc",
)


def inspect_system_root_env(tool,image,scratch,output,source,system_pin,factory_pin,main,ramdisk):
    """Check selected System-as-root paths without following aliases or inventing a root file."""
    from r800_extract_ext4 import command
    checkout_sha(source)
    root=Path(output)
    if (os.geteuid()==0 or root.parent.is_symlink() or not root.parent.is_dir() or
            root.parent.stat().st_mode&0o077 or root.exists() or root.is_symlink() or
            not PIN.fullmatch(system_pin) or not PIN.fullmatch(factory_pin) or
            main["source_sha"]!=source or main["system_sha256"]!=system_pin or
            main["factory_sha256"]!=factory_pin or ROOT_IMPORT not in main["literal_import_candidates"] or
            ramdisk["source_sha"]!=source or ramdisk["factory_sha256"]!=factory_pin or
            ramdisk["safe_to_flash"] is not False):
        raise ValueError("Matching private donor boot and system inputs required")
    rows={}
    payload={}
    for i,path in enumerate(ROOT_ENV_CANDIDATES):
        result=command(tool,image,"stat "+path)
        if "File not found" in result.stderr and not result.stdout.strip():
            rows[path]={"status":"ABSENT_AT_SELECTED_PATH"}
            continue
        meta=re.search(r"Inode:\s+([1-9][0-9]*)\s+Type:\s+(\w+)",result.stdout)
        if not meta:
            raise ValueError("Unrecognized original root RC inode metadata: "+path)
        kind=meta[2]
        if kind=="symlink":
            target=re.search(r'^Fast link dest:\s*"([^"\r\n]+)"\s*$',result.stdout,re.M)
            rows[path]={"status":"SYMLINK_NOT_FOLLOWED","target":target[1] if target and
                        len(target[1])<=512 and re.fullmatch(r"[A-Za-z0-9_./@+-]+",target[1]) else None}
            continue
        if kind!="regular":
            rows[path]={"status":"UNSUPPORTED_INODE_TYPE","inode_type":kind}
            continue
        raw=ext4_member(tool,image,path,MAX_RC,scratch)
        if raw is None:
            raise ValueError("Root RC vanished during inspection")
        context,label=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or
                label.rstrip(b"\0").decode("ascii")!=context):
            raise ValueError("Original root RC context mismatch: "+path)
        name=f"candidate-{i}.rc"
        payload[name]=raw
        payload[name+".xattr"]=label
        rows[path]={"status":"REGULAR_PRIVATE_READBACK","bytes":len(raw),"sha256":sha(raw),
                    "context":context,"xattr_sha256":sha(label),"private_name":name,**lexical_hints(raw)}
    root.mkdir(mode=0o700,exist_ok=False)
    for name,data in payload.items():
        dest=root/name
        with dest.open("xb") as out:
            out.write(data)
        dest.chmod(0o400)
        if dest.read_bytes()!=data:
            raise ValueError("Original root RC private readback mismatch")
    checkout_sha(source)
    return {"status":"ORIGINAL_SYSTEM_ROOT_RC_CANDIDATES_ONLY",
            "source_sha":source,"factory_sha256":factory_pin,"system_sha256":system_pin,
            "main_rc_sha256":main["sha256"],"boot_sha256":ramdisk["boot_sha256"],
            "ramdisk_root_import_absence_verified":ramdisk["root_import_absence_verified"],
            "candidates":rows,"root_system_member_retained":rows[ROOT_IMPORT]["status"]=="REGULAR_PRIVATE_READBACK",
            "effective_root_import_verified":False,"import_closure_verified":False,
            "original_boot_script_parsed_verified":False,"safe_to_flash":False}


IMPORT_PROPERTY_KEYS=("ro.hardware","ro.boot.hardware","ro.zygote")


def import_property_literals(defaults,root,ramdisk,source):
    """Keep distinct literal observations; never decide property precedence or runtime values."""
    from r800_wear51_boot_defaults import read_private, ALLOWED
    checkout_sha(source)
    if (defaults["status"]!="PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY" or
            defaults["source_sha"]!=source or ramdisk["source_sha"]!=source or
            defaults["factory_sha256"]!=ramdisk["factory_sha256"] or
            defaults["private_readback_verified"] is not True or ramdisk["safe_to_flash"] is not False):
        raise ValueError("Same-head original build.prop and boot evidence required")
    records=[]
    for base,row in sorted(defaults["partitions"].items()):
        if base not in ALLOWED:
            raise ValueError("Unexpected boot-default partition")
        if not row["build_prop_present"]:
            continue
        raw=read_private(root,base+".prop",row["sha256"],row["bytes"])
        for n,line in enumerate(raw.decode("utf-8").splitlines(),1):
            if line.lstrip().startswith("#"):
                continue
            key,sep,value=line.partition("=")
            key,value=key.strip(),value.strip()
            if sep and key in IMPORT_PROPERTY_KEYS:
                records.append({"key":key,"value":value if re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",value) else None,
                                "partition":base,"line":n,"file_sha256":row["sha256"]})
                if len(records)>128:
                    raise ValueError("Import property literal budget exceeded")
    candidates={key:sorted({r["value"] for r in records if r["key"]==key and r["value"] is not None})
                for key in IMPORT_PROPERTY_KEYS}
    checkout_sha(source)
    return {"status":"ORIGINAL_IMPORT_PROPERTY_LITERALS_ONLY","source_sha":source,
            "factory_sha256":defaults["factory_sha256"],"boot_sha256":ramdisk["boot_sha256"],
            "build_prop_records":records,"literal_candidates":candidates,
            "boot_header_hardware_candidates":ramdisk["boot_header_hardware_candidates"],
            "effective_property_values_verified":False,"dynamic_imports_resolved":False,
            "import_closure_verified":False,"safe_to_flash":False}


ZYGOTE_IMPORTS={
    "/system/etc/init/hw/init."+chr(36)+"{ro.zygote}.rc",
    "/system/etc/init/hw/init.boringssl."+chr(36)+"{ro.zygote}.rc",
}


def zygote32_candidates(main):
    templates=main["unresolved_single_token_import_candidates"]
    if len(templates)!=len(set(templates)) or not ZYGOTE_IMPORTS<=set(templates):
        raise ValueError("Exact original zygote import templates required")
    return sorted(path.replace(chr(36)+"{ro.zygote}","zygote32") for path in ZYGOTE_IMPORTS)


def inspect_zygote_candidate_inode(tool,image,path):
    """Classify exact source inode before attempting regular-file extraction."""
    from r800_extract_ext4 import command
    result=command(tool,image,"stat "+path)
    if "File not found" in result.stderr and not result.stdout.strip():
        return {"status":"ABSENT_AT_SELECTED_PATH"}
    meta=re.search(r"Inode:\s+([1-9][0-9]*)\s+Type:\s+(\w+)",result.stdout)
    size=re.search(r"\bSize:\s+([0-9]+)",result.stdout)
    if not meta or not size:
        raise ValueError("Unrecognized original ARM32 candidate inode: "+path)
    kind=meta[2]
    length=int(size[1])
    if kind=="symlink":
        target=re.search(r'^Fast link dest:\s*"([^"\r\n]+)"\s*$',result.stdout,re.M)
        return {"status":"SYMLINK_NOT_FOLLOWED","bytes":length,
                "target":target[1] if target and len(target[1])<=512 and
                re.fullmatch(r"[A-Za-z0-9_./@+-]+",target[1]) else None}
    if kind!="regular":
        return {"status":"UNSUPPORTED_INODE_TYPE","inode_type":kind,"bytes":length}
    if length==0:
        return {"status":"EMPTY_REGULAR_NOT_STAGED","bytes":0}
    if length>MAX_RC:
        raise ValueError("Original ARM32 candidate exceeds size budget: "+path)
    return {"status":"REGULAR_NONEMPTY","bytes":length}


def stage_zygote32_candidates(tool,image,scratch,output,source,system_pin,factory_pin,main,main_root):
    """Retain explicitly named ARM32 candidates; selection is checked against vendor later."""
    checkout_sha(source)
    boot_script_entries(main,main_root,main)
    root=Path(output)
    if (os.geteuid()==0 or root.parent.is_symlink() or not root.parent.is_dir() or
            root.parent.stat().st_mode&0o077 or main["source_sha"]!=source or
            main["system_sha256"]!=system_pin or main["factory_sha256"]!=factory_pin):
        raise ValueError("Matching private original System required")
    from r800_wear51_boot_defaults import read_private
    raw=read_private(main_root,"init.rc",main["sha256"],main["bytes"],limit=MAX_RC)
    if lexical_hints(raw)["unresolved_single_token_import_candidates"]!=main["unresolved_single_token_import_candidates"]:
        raise ValueError("Original import templates changed")
    payload,rows,unretained={},{},{}
    for path in zygote32_candidates(main):
        name=path.rsplit("/",1)[1]
        inode=inspect_zygote_candidate_inode(tool,image,path)
        if inode["status"]!="REGULAR_NONEMPTY":
            unretained[path]=inode
            continue
        data=ext4_member(tool,image,path,MAX_RC,scratch)
        if data is None or len(data)!=inode["bytes"]:
            raise ValueError("Original ARM32 import changed during extraction: "+path)
        context,label=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or
                label.rstrip(b"\0").decode("ascii")!=context):
            raise ValueError("Original ARM32 import label mismatch: "+path)
        payload[name]=data
        payload[name+".xattr"]=label
        rows[path]={"private_name":name,"bytes":len(data),"sha256":sha(data),
                    "context":context,"xattr_sha256":sha(label),**lexical_hints(data)}
    root.mkdir(mode=0o700,exist_ok=False)
    for name,data in payload.items():
        dest=root/name
        with dest.open("xb") as out:
            out.write(data)
        dest.chmod(0o400)
        if dest.read_bytes()!=data:
            raise ValueError("ARM32 import private readback mismatch")
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_ZYGOTE32_RC_CANDIDATES_ONLY",
            "source_sha":source,"system_sha256":system_pin,"factory_sha256":factory_pin,
            "main_rc_sha256":main["sha256"],"candidate_value":"zygote32","members":rows,
            "unretained_candidates":unretained,"all_zygote_candidates_retained":not unretained,
            "private_readback_verified":True,"effective_property_values_verified":False,
            "dynamic_imports_resolved":False,"import_closure_verified":False,"safe_to_flash":False}


def bind_zygote32_literals(main,bootstrap,candidates,root,literals,defaults,defaults_root):
    """Bind candidate bytes to a uniquely observed vendor literal, not a live property."""
    from r800_wear51_boot_defaults import read_private
    root=Path(root)
    if (root.is_symlink() or not root.is_dir() or root.stat().st_mode&0o077 or
            candidates["status"]!="PRIVATE_ORIGINAL_ZYGOTE32_RC_CANDIDATES_ONLY" or
            literals["status"]!="ORIGINAL_IMPORT_PROPERTY_LITERALS_ONLY" or
            defaults["status"]!="PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY" or
            defaults["private_readback_verified"] is not True or
            candidates["private_readback_verified"] is not True or
            candidates["main_rc_sha256"]!=main["sha256"] or candidates["candidate_value"]!="zygote32" or
            any(candidates[k]!=main[k] or candidates[k]!=bootstrap[k]
                for k in ("source_sha","system_sha256","factory_sha256")) or
            any(literals[k]!=main[k] or defaults[k]!=main[k] for k in ("source_sha","factory_sha256")) or
            literals["literal_candidates"]["ro.zygote"]!=["zygote32"] or
            any(literals.get(k) is not False for k in ("effective_property_values_verified",
                "dynamic_imports_resolved","import_closure_verified","safe_to_flash")) or
            any(candidates.get(k) is not False for k in ("effective_property_values_verified",
                "dynamic_imports_resolved","import_closure_verified","safe_to_flash"))):
        raise ValueError("Unique original zygote32 literal and matching private intake required")
    vendor=defaults["partitions"]["vendor"]
    raw=read_private(defaults_root,"vendor.prop",vendor["sha256"],vendor["bytes"])
    records=[]
    for n,line in enumerate(raw.decode("utf-8").splitlines(),1):
        key,sep,value=line.partition("=")
        if sep and key.strip()=="ro.zygote":
            records.append({"key":"ro.zygote","value":value.strip(),"line":n,"partition":"vendor",
                            "file_sha256":vendor["sha256"]})
    observed=[r for r in literals["build_prop_records"] if r["key"]=="ro.zygote"]
    if len(records)!=1 or records[0]["value"]!="zygote32" or records!=observed:
        raise ValueError("Vendor zygote literal evidence mismatch")
    paths=zygote32_candidates(main)
    retained=set(candidates["members"])
    unretained=candidates["unretained_candidates"]
    if (retained&set(unretained) or retained|set(unretained)!=set(paths) or
            candidates["all_zygote_candidates_retained"] is not (not unretained) or
            {p.name for p in root.iterdir()}!={p.rsplit("/",1)[1]+suffix
                for p in retained for suffix in ("",".xattr")}):
        raise ValueError("Unexpected original ARM32 candidate paths")
    for path,row in unretained.items():
        status=row["status"]
        if status=="ABSENT_AT_SELECTED_PATH":
            valid=set(row)=={"status"}
        elif status=="EMPTY_REGULAR_NOT_STAGED":
            valid=set(row)=={"status","bytes"} and type(row["bytes"]) is int and row["bytes"]==0
        elif status=="SYMLINK_NOT_FOLLOWED":
            target=row["target"]
            valid=(set(row)=={"status","bytes","target"} and type(row["bytes"]) is int and
                   row["bytes"]>0 and (target is None or isinstance(target,str) and
                   0<len(target)<=512 and re.fullmatch(r"[A-Za-z0-9_./@+-]+",target)))
        elif status=="UNSUPPORTED_INODE_TYPE":
            valid=(set(row)=={"status","bytes","inode_type"} and type(row["bytes"]) is int and
                   row["bytes"]>=0 and row["inode_type"] not in ("regular","symlink") and
                   re.fullmatch(r"\w+",row["inode_type"]))
        else:
            valid=False
        if not valid:
            raise ValueError("Invalid unretained ARM32 candidate observation: "+path)
    entries={}
    for path in sorted(retained):
        name=path.rsplit("/",1)[1]
        row=candidates["members"][path]
        if row["private_name"]!=name or type(row["bytes"]) is not int or not 0<row["bytes"]<=MAX_RC:
            raise ValueError("Original ARM32 candidate metadata mismatch")
        data=read_private(root,name,row["sha256"],row["bytes"],limit=MAX_RC)
        if any(row.get(k)!=v for k,v in lexical_hints(data).items()):
            raise ValueError("Original ARM32 candidate hints changed")
        label=read_private(root,name+".xattr",row["xattr_sha256"],limit=256)
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or
                label.rstrip(b"\0").decode("ascii")!=row["context"]):
            raise ValueError("Original ARM32 candidate context changed")
        entries[path]={k:row[k] for k in ("bytes","sha256","context","xattr_sha256")}
    return {"status":"ORIGINAL_ZYGOTE32_LITERAL_BOUND_RC_CANDIDATES_ONLY",
            "source_sha":main["source_sha"],"system_sha256":main["system_sha256"],
            "factory_sha256":main["factory_sha256"],"main_rc_sha256":main["sha256"],
            "vendor_property_record":records[0],"members":entries,
            "unretained_candidates":unretained,"all_zygote_candidates_retained":not unretained,
            "unresolved_hardware_imports":[p for p in main["unresolved_single_token_import_candidates"]
                                          if p not in ZYGOTE_IMPORTS],
            "effective_property_values_verified":False,"dynamic_imports_resolved":False,
            "import_closure_verified":False,"safe_to_flash":False}


BORINGSSL_ALIAS="/system/etc/init/hw/init.boringssl.zygote32.rc"
BORINGSSL_TARGET_NAME="init.boringssl.zygote64_32.rc"
BORINGSSL_TARGET="/system/etc/init/hw/"+BORINGSSL_TARGET_NAME


def stage_boringssl_alias(tool,image,scratch,output,source,system_pin,factory_pin,main,candidates):
    """Retain the exact one-hop donor alias and target without following host links."""
    checkout_sha(source)
    root=Path(output)
    if (os.geteuid()==0 or root.parent.is_symlink() or not root.parent.is_dir() or
            root.parent.stat().st_mode&0o077 or root.exists() or root.is_symlink() or
            not PIN.fullmatch(system_pin) or not PIN.fullmatch(factory_pin) or
            candidates["status"]!="PRIVATE_ORIGINAL_ZYGOTE32_RC_CANDIDATES_ONLY" or
            candidates["private_readback_verified"] is not True or
            candidates["main_rc_sha256"]!=main["sha256"] or
            any(main[k]!=v or candidates[k]!=v for k,v in (
                ("source_sha",source),("system_sha256",system_pin),("factory_sha256",factory_pin))) or
            BORINGSSL_ALIAS not in zygote32_candidates(main) or candidates["safe_to_flash"] is not False):
        raise ValueError("Same-head original alias inputs required")
    link=inspect_zygote_candidate_inode(tool,image,BORINGSSL_ALIAS)
    observed=candidates["unretained_candidates"].get(BORINGSSL_ALIAS)
    if (link!=observed or link.get("status")!="SYMLINK_NOT_FOLLOWED" or
            link.get("target")!=BORINGSSL_TARGET_NAME or link.get("bytes")!=len(BORINGSSL_TARGET_NAME)):
        raise ValueError("Original BoringSSL alias identity mismatch")
    target=inspect_zygote_candidate_inode(tool,image,BORINGSSL_TARGET)
    if target["status"]!="REGULAR_NONEMPTY":
        raise ValueError("Original BoringSSL alias target is not a nonempty regular file")
    raw=ext4_member(tool,image,BORINGSSL_TARGET,MAX_RC,scratch)
    if raw is None or len(raw)!=target["bytes"]:
        raise ValueError("Original BoringSSL target changed")
    alias_context,alias_label=read_original_xattr(tool,image,BORINGSSL_ALIAS,stat.S_IFLNK,scratch)
    target_context,target_label=read_original_xattr(tool,image,BORINGSSL_TARGET,stat.S_IFREG,scratch)
    for context,label in ((alias_context,alias_label),(target_context,target_label)):
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or
                label.rstrip(b"\0").decode("ascii")!=context):
            raise ValueError("Original BoringSSL inode label mismatch")
    hints=lexical_hints(raw)
    files={"alias.target":BORINGSSL_TARGET_NAME.encode("ascii"),"alias.xattr":alias_label,
           BORINGSSL_TARGET_NAME:raw,BORINGSSL_TARGET_NAME+".xattr":target_label}
    root.mkdir(mode=0o700,exist_ok=False)
    for name,data in files.items():
        dest=root/name
        with dest.open("xb") as out:
            out.write(data)
        dest.chmod(0o400)
        if dest.read_bytes()!=data:
            raise ValueError("Original BoringSSL alias private readback mismatch")
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_BORINGSSL_RC_ALIAS_TARGET_ONLY","source_sha":source,
            "system_sha256":system_pin,"factory_sha256":factory_pin,"main_rc_sha256":main["sha256"],
            "alias":{"path":BORINGSSL_ALIAS,"target":BORINGSSL_TARGET_NAME,"bytes":link["bytes"],
                     "target_sha256":sha(files["alias.target"]),"context":alias_context,
                     "xattr_sha256":sha(alias_label)},
            "target":{"path":BORINGSSL_TARGET,"bytes":len(raw),"sha256":sha(raw),
                      "context":target_context,"xattr_sha256":sha(target_label),**hints},
            "private_readback_verified":True,"symlink_created":False,
            "guest_symlink_resolution_verified":False,"import_closure_verified":False,
            "original_boot_script_parsed_verified":False,"safe_to_flash":False}


def verify_boringssl_alias(report,root,binding):
    """Revalidate the privately retained alias against the literal-bound candidate report."""
    from r800_wear51_boot_defaults import read_private
    root=Path(root)
    alias,target=report["alias"],report["target"]
    if (root.is_symlink() or not root.is_dir() or root.stat().st_mode&0o077 or
            report["status"]!="PRIVATE_ORIGINAL_BORINGSSL_RC_ALIAS_TARGET_ONLY" or
            binding["status"]!="ORIGINAL_ZYGOTE32_LITERAL_BOUND_RC_CANDIDATES_ONLY" or
            any(report[k]!=binding[k] for k in ("source_sha","system_sha256","factory_sha256","main_rc_sha256")) or
            binding["unretained_candidates"].get(BORINGSSL_ALIAS)!={
                "status":"SYMLINK_NOT_FOLLOWED","bytes":len(BORINGSSL_TARGET_NAME),"target":BORINGSSL_TARGET_NAME} or
            alias["path"]!=BORINGSSL_ALIAS or alias["target"]!=BORINGSSL_TARGET_NAME or
            alias["bytes"]!=len(BORINGSSL_TARGET_NAME) or target["path"]!=BORINGSSL_TARGET or
            type(target["bytes"]) is not int or not 0<target["bytes"]<=MAX_RC or
            report["private_readback_verified"] is not True or
            any(report.get(k) is not False for k in ("symlink_created","guest_symlink_resolution_verified",
                "import_closure_verified","original_boot_script_parsed_verified","safe_to_flash")) or
            binding["safe_to_flash"] is not False or
            {p.name for p in root.iterdir()}!={"alias.target","alias.xattr",BORINGSSL_TARGET_NAME,
                                               BORINGSSL_TARGET_NAME+".xattr"}):
        raise ValueError("Original BoringSSL alias binding mismatch")
    link=read_private(root,"alias.target",alias["target_sha256"],alias["bytes"],limit=512)
    if link!=BORINGSSL_TARGET_NAME.encode("ascii"):
        raise ValueError("Original BoringSSL alias destination changed")
    raw=read_private(root,BORINGSSL_TARGET_NAME,target["sha256"],target["bytes"],limit=MAX_RC)
    if any(target.get(k)!=v for k,v in lexical_hints(raw).items()):
        raise ValueError("Original BoringSSL target hints changed")
    for row,name in ((alias,"alias.xattr"),(target,BORINGSSL_TARGET_NAME+".xattr")):
        label=read_private(root,name,row["xattr_sha256"],limit=256)
        if (not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or
                label.rstrip(b"\0").decode("ascii")!=row["context"]):
            raise ValueError("Original BoringSSL alias or target context changed")
    return {"status":"ORIGINAL_BORINGSSL_RC_ALIAS_LITERAL_BOUND_ONLY",
            "source_sha":report["source_sha"],"system_sha256":report["system_sha256"],
            "factory_sha256":report["factory_sha256"],"main_rc_sha256":report["main_rc_sha256"],
            "alias":alias,"target":target,"private_readback_verified":True,
            "guest_symlink_resolution_verified":False,"import_closure_verified":False,
            "original_boot_script_parsed_verified":False,"safe_to_flash":False}


ZYGOTE32_RC="/system/etc/init/hw/init.zygote32.rc"


def zygote_disk_entries(main,bootstrap,candidates,root,literals,defaults,defaults_root,alias_report,alias_root):
    """Fixed System-only extension; preserve the relative symlink as a distinct inode."""
    binding=bind_zygote32_literals(main,bootstrap,candidates,root,literals,defaults,defaults_root)
    verified=verify_boringssl_alias(alias_report,alias_root,binding)
    if (set(binding["members"])!={ZYGOTE32_RC} or
            set(binding["unretained_candidates"])!={BORINGSSL_ALIAS}):
        raise ValueError("Unexpected Zygote32 regular member or alias plan")
    target=verified["target"]
    alias=verified["alias"]
    regular=binding["members"][ZYGOTE32_RC]
    entries={
        ZYGOTE32_RC:{**regular,"mode":0o444,"private_file":"init.zygote32.rc",
                     "private_xattr":"init.zygote32.rc.xattr"},
        BORINGSSL_TARGET:{**{k:target[k] for k in ("bytes","sha256","context","xattr_sha256")},
                         "mode":0o444,"private_file":BORINGSSL_TARGET_NAME,
                         "private_xattr":BORINGSSL_TARGET_NAME+".xattr"},
        BORINGSSL_ALIAS:{"bytes":alias["bytes"],"sha256":alias["target_sha256"],
                         "context":alias["context"],"xattr_sha256":alias["xattr_sha256"],
                         "mode":0o777,"private_file":"alias.target","private_xattr":"alias.xattr",
                         "symlink_target":BORINGSSL_TARGET_NAME},
    }
    return entries


def zygote_access_manifest(bootstrap,derived,baseline,main,main_root,imports,imports_root,
                           candidates,zygote_root,literals,defaults,defaults_root,alias_report,alias_root):
    """Validate every regular member and the single separately probed alias."""
    from r800_wear51_boot_defaults import defaults_entries
    base=defaults_entries(defaults)
    additions=boot_script_entries(main,main_root,bootstrap)
    direct=direct_import_entries(imports,imports_root,main,bootstrap)
    zygote=zygote_disk_entries(main,bootstrap,candidates,zygote_root,literals,defaults,defaults_root,alias_report,alias_root)
    entries={}
    for group in (base,additions,direct,zygote):
        if set(entries)&set(group) or set(group)&set(bootstrap["source_inode_labels"]):
            raise ValueError("Overlapping Zygote32 access manifest")
        entries.update(group)
    regular={k:{field:v[field] for field in ("bytes","sha256","mode")}
             for k,v in entries.items() if v["bytes"] and "symlink_target" not in v}
    labels={k:{field:v[field] for field in ("context","xattr_sha256")} for k,v in entries.items()}
    link=zygote[BORINGSSL_ALIAS]
    expected_link={"target":link["symlink_target"],"target_sha256":link["sha256"],
                   "bytes":link["bytes"],"mode":link["mode"]}
    expected_members={**bootstrap["members"],**regular}
    expected_labels={**bootstrap["source_inode_labels"],**labels}
    if (derived["status"]!="PRIVATE_ORIGINAL_INIT_ZYGOTE32_RC_EXT4_READBACK_ONLY" or
            baseline["status"]!="PRIVATE_ORIGINAL_INIT_DIRECT_IMPORTS_EXT4_READBACK_ONLY" or
            any(derived[k]!=baseline[k] for k in ("source_sha","factory_sha256","base_image_sha256","image_bytes")) or
            derived["source_sha"]!=bootstrap["source_sha"] or derived["factory_sha256"]!=bootstrap["factory_sha256"] or
            derived["base_image_sha256"]!=bootstrap["image_sha256"] or
            not PIN.fullmatch(derived["image_sha256"]) or derived["image_sha256"]==baseline["image_sha256"] or
            derived["members"]!=expected_members or derived["source_inode_labels"]!=expected_labels or
            derived["added_paths"]!=sorted(entries) or derived["symlinks"]!={BORINGSSL_ALIAS:expected_link} or
            baseline["members"]!={k:v for k,v in expected_members.items() if k not in zygote} or
            baseline["source_inode_labels"]!={k:v for k,v in expected_labels.items() if k not in zygote} or
            any(derived.get(k) is not True for k in ("original_zygote32_rc_disk_readback_verified",
                "original_rc_symlink_disk_readback_verified","all_original_members_readback_verified",
                "previous_control_disks_unchanged","base_image_unchanged")) or
            any(derived.get(k) is not False for k in ("guest_symlink_resolution_verified","root_environment_installed",
                "dynamic_imports_resolved","original_boot_script_parsed_verified","import_closure_verified",
                "android_init_started","safe_to_flash")) or
            link["context"]!="u:object_r:system_file:s0" or regular[BORINGSSL_TARGET]["bytes"]!=392):
        raise ValueError("Zygote32 disk evidence differs from fixed original extension")
    return zygote_guest_manifest(bootstrap,entries,expected_members)


def zygote_guest_manifest(bootstrap,entries,members):
    """Reuse the canonical guest manifest; EXT4 root inode is not guest root."""
    from r800_wear51_init_payload import policy_manifest
    lines=policy_manifest(bootstrap).splitlines()
    for path,row in sorted(entries.items()):
        if path==BORINGSSL_ALIAS:
            if row.get("symlink_target")!=BORINGSSL_TARGET_NAME:
                raise ValueError("Unexpected original RC alias")
            continue
        if (not literal_path(path) or len(path)>159 or
                not (path.startswith("/system/") or path in ("/apex","/vendor","/vendor/build.prop")) or
                "symlink_target" in row or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or
                len(row["context"])>95 or not PIN.fullmatch(row["xattr_sha256"]) or
                type(row["bytes"]) is not int or not 0<=row["bytes"]<=16*1024**2 or
                row["mode"]!=(0o444 if row["bytes"] else 0o755)):
            raise ValueError("Invalid Zygote32 guest manifest addition: "+path)
        lines.append(f"{path} {row['context']} {row['bytes']} {row['mode']:04o}".encode("ascii"))
    lines.sort()
    paths=[line.split()[0] for line in lines]
    expected=set(bootstrap["source_inode_labels"])|set(entries)
    expected-={"/",BORINGSSL_ALIAS}
    if (len(paths)!=len(set(paths)) or set(paths)!={p.encode("ascii") for p in expected} or
            b"/" in paths or BORINGSSL_ALIAS.encode("ascii") in paths):
        raise ValueError("Guest manifest path coverage mismatch")
    result=b"\n".join(lines)+b"\n"
    if not 0<len(result)<16384 or len(lines)>256 or sum(r["bytes"] for r in members.values())>48*1024**2:
        raise ValueError("Zygote32 guest manifest exceeds diagnostic budget")
    return result


def root_env_archive_input(report,root,main,bootstrap):
    """Retain the exact System-as-root RC in a diagnostic initramfs, not an EXT4 alias."""
    from r800_wear51_boot_defaults import read_private
    root=Path(root)
    if (root.is_symlink() or not root.is_dir() or root.stat().st_mode&0o077 or
            report["status"]!="ORIGINAL_SYSTEM_ROOT_RC_CANDIDATES_ONLY" or
            any(report[k]!=main[k] or report[k]!=bootstrap[k]
                for k in ("source_sha","system_sha256","factory_sha256")) or
            report["main_rc_sha256"]!=main["sha256"] or
            report["ramdisk_root_import_absence_verified"] is not True or
            report["root_system_member_retained"] is not True or
            set(report["candidates"])!=set(ROOT_ENV_CANDIDATES) or
            ROOT_IMPORT not in main["literal_import_candidates"] or
            any(report.get(k) is not False for k in ("effective_root_import_verified",
                "import_closure_verified","original_boot_script_parsed_verified","safe_to_flash"))):
        raise ValueError("Original System root environment evidence required")
    row=report["candidates"][ROOT_IMPORT]
    if (row["status"]!="REGULAR_PRIVATE_READBACK" or row["private_name"]!="candidate-0.rc" or
            row["bytes"]!=621 or row["context"]!="u:object_r:rootfs:s0" or
            any(report["candidates"][p]!={"status":"ABSENT_AT_SELECTED_PATH"}
                for p in ROOT_ENV_CANDIDATES if p!=ROOT_IMPORT) or
            {p.name for p in root.iterdir()}!={"candidate-0.rc","candidate-0.rc.xattr"}):
        raise ValueError("Unexpected original root RC candidate")
    raw=read_private(root,"candidate-0.rc",row["sha256"],row["bytes"],limit=MAX_RC)
    label=read_private(root,"candidate-0.rc.xattr",row["xattr_sha256"],limit=256)
    if (label.rstrip(b"\0").decode("ascii")!=row["context"] or
            any(row.get(k)!=v for k,v in lexical_hints(raw).items())):
        raise ValueError("Original root environment content or label changed")
    return raw


HARDWARE_RC_DIRS={"system":("/",),"vendor":("/etc/init/hw","/vendor/etc/init/hw")}
HARDWARE_RC_NAME=re.compile(r"init\.([A-Za-z0-9_][A-Za-z0-9_.-]{0,95})\.rc")


def hardware_rc_names(listing):
    """Report filenames, not an asserted hardware property or chosen board."""
    if listing["status"]!="DIRECTORY_OBSERVED":
        if listing["entries"]:
            raise ValueError("Invalid absent hardware RC directory")
        return {}
    result={}
    for name,row in sorted(listing["entries"].items()):
        match=HARDWARE_RC_NAME.fullmatch(name)
        if not match or name=="init.environ.rc":
            continue
        if row["type"] not in ("regular","symlink","directory","other"):
            raise ValueError("Unknown hardware RC inode type")
        result[name]={**row,"filename_suffix":match[1]}
    if len(result)>256:
        raise ValueError("Hardware RC name budget exceeded")
    return result



def hardware_rc_dependency_hints(raw):
    """Bounded literal path inventory; never parse shell or expand properties."""
    lexical_hints(raw)
    paths={"device":set(),"sysfs":set(),"module":set(),"other":set()}
    unresolved=0
    continued=False
    for line in raw.decode("utf-8").splitlines():
        previous=continued
        continued=line.rstrip().endswith("\\")
        stripped=line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if previous or continued:
            unresolved+=1
            continue
        for token in stripped.split():
            if token.startswith("#"):
                break
            if not token.startswith("/"):
                if token.startswith(("\"", "'")) and "/" in token:
                    unresolved+=1
                continue
            if not literal_path(token):
                unresolved+=1
                continue
            kind=("device" if token=="/dev" or token.startswith("/dev/") else
                  "sysfs" if token=="/sys" or token.startswith("/sys/") else
                  "module" if token.endswith(".ko") or "/lib/modules/" in token else "other")
            paths[kind].add(token)
            if sum(map(len,paths.values()))>2048:
                raise ValueError("Hardware RC dependency path budget exceeded")
    return {"literal_path_candidates":{k:sorted(v) for k,v in paths.items()},
            "unresolved_path_or_continuation_count":unresolved,
            "lexical_dependency_hints_only":True,
            "runtime_dependencies_verified":False,
            "hardware_compatible_verified":False,
            "commands_executed":False}


def inspect_hardware_rc_sources(image,pin,partition,source,factory,*,vendor_labels=None,cgroup_payload=None):
    """Inspect only the directories addressed by the original dynamic templates."""
    import shutil,tempfile
    from r800_extract_ext4 import snapshot_image
    from r800_pixel_runtime_layout import list_directory
    from r800_donor_preflight import digest
    from r800_wear51_boot_defaults import partition_base
    checkout_sha(source)
    base=partition_base(partition)
    if base not in HARDWARE_RC_DIRS or not PIN.fullmatch(pin) or not PIN.fullmatch(factory):
        raise ValueError("Explicit pinned System or Vendor required")
    tool=shutil.which("debugfs")
    if not tool:
        raise ValueError("debugfs required")
    rows={}
    with tempfile.TemporaryDirectory(prefix="r800-hardware-rc-") as tmp:
        scratch=Path(tmp)
        private=scratch/"partition.img"
        snapshot_image(image,private,pin)
        for directory in HARDWARE_RC_DIRS[base]:
            listing=list_directory(tool,private,directory)
            if listing["status"] not in ("DIRECTORY_OBSERVED","NOT_FOUND","NOT_DIRECTORY"):
                raise ValueError("Unrecognized hardware RC directory observation")
            candidates={}
            for name,entry in hardware_rc_names(listing).items():
                path=directory.rstrip("/")+"/"+name
                inode=inspect_zygote_candidate_inode(tool,private,path)
                row={**entry,"source_path":path,"inode_observation":inode}
                if entry["type"]=="regular" and inode["status"]=="REGULAR_NONEMPTY":
                    raw=ext4_member(tool,private,path,MAX_RC,scratch)
                    if raw is None or len(raw)!=inode["bytes"] or len(raw)!=entry["bytes"]:
                        raise ValueError("Hardware RC source changed")
                    context,label=read_original_xattr(tool,private,path,stat.S_IFREG,scratch)
                    row.update(sha256=sha(raw),context=context,xattr_sha256=sha(label),**lexical_hints(raw),
                               dependency_hints=hardware_rc_dependency_hints(raw))
                candidates[name]=row
            rows[directory]={"status":listing["status"],"candidates":candidates}
        if vendor_labels is not None:
            if base!="vendor":
                raise ValueError("Vendor labels require original vendor image")
            from r800_wear51_vendor_rc_fixture import stage_vendor_labels
            vendor_label_report=stage_vendor_labels(tool,private,scratch,vendor_labels,source,pin,factory)
        else:
            vendor_label_report=None
        from r800_wear51_cgroup_intake import inspect_cgroup_members
        cgroup_report=inspect_cgroup_members(tool,private,scratch,base)
        if base=="system":
            cgroup_report["root_etc_inode"]=inspect_zygote_candidate_inode(tool,private,"/etc")
            from r800_wear51_early_dependencies import inspect_system_members
            early_members=inspect_system_members(tool,private,scratch)
        else:
            early_members=None
        if cgroup_payload is not None:
            from r800_wear51_cgroup_payload import stage_original_members
            cgroup_payload_report=stage_original_members(tool,private,scratch,cgroup_payload,base,
                source,pin,factory,cgroup_report)
        else:
            cgroup_payload_report=None
        if digest(private,4*1024**3)["sha256"]!=pin or digest(image,4*1024**3)["sha256"]!=pin:
            raise ValueError("Original hardware RC partition changed")
    checkout_sha(source)
    return {"status":"ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY","source_sha":source,
            "factory_sha256":factory,"partition":base,"image_sha256":pin,"directories":rows,
            "cgroup_config_inventory":cgroup_report,
            **({"early_boot_dependency_inventory":early_members} if early_members is not None else {}),
            **({"cgroup_private_payload":cgroup_payload_report} if cgroup_payload_report is not None else {}),
            **({"vendor_fixture_labels":vendor_label_report} if vendor_label_report is not None else {}),
            "effective_ro_hardware_verified":False,"hardware_rc_selected":False,
            "r800_hardware_compatible":False,"safe_to_flash":False}



def hardware_rc_target_hints(dependencies,dts,config):
    """Correlate literal donor paths with checked-in target metadata, not runtime."""
    if not isinstance(dts,bytes) or not 0<len(dts)<=1024*1024 or not isinstance(config,bytes) or not 0<len(config)<=512*1024:
        raise ValueError("Target metadata outside audit budget")
    dt=dts.decode("utf-8")
    settings={}
    for line in config.decode("utf-8").splitlines():
        enabled=re.fullmatch(r"(CONFIG_[A-Za-z0-9_]+)=(.*)",line)
        disabled=re.fullmatch(r"# (CONFIG_[A-Za-z0-9_]+) is not set",line)
        if enabled or disabled:
            key=enabled[1] if enabled else disabled[1]
            if key in settings:
                raise ValueError("Duplicate target configuration setting")
            settings[key]=enabled[2] if enabled else "n"
    nodes={}
    for match in re.finditer(r"(?m)^\s*([A-Za-z0-9_,.+-]+)@(?:0x)?([0-9a-fA-F]+)\s*\{",dt):
        nodes.setdefault((match[1].lower(),int(match[2],16)),[]).append(match[0].strip())
    cpu_ids=sorted(address for name,address in nodes if name=="cpu")
    limit=settings.get("CONFIG_NR_CPUS")
    if not limit or not re.fullmatch(r"[1-9][0-9]{0,3}",limit):
        raise ValueError("Explicit target CPU limit required")
    if dependencies.get("lexical_dependency_hints_only") is not True or any(
            dependencies.get(k) is not False for k in ("runtime_dependencies_verified",
            "hardware_compatible_verified","commands_executed")):
        raise ValueError("Unverified literal donor inventory required")
    groups=dependencies["literal_path_candidates"]
    if set(groups)!={"device","sysfs","module","other"}:
        raise ValueError("Unexpected donor dependency categories")
    observations={}
    for group,paths in sorted(groups.items()):
        if not isinstance(paths,list) or len(paths)>2048 or any(not isinstance(p,str) or not literal_path(p) for p in paths) or len(paths)!=len(set(paths)):
            raise ValueError("Invalid literal donor dependency paths")
        for path in paths:
            if path in observations:
                raise ValueError("Duplicate donor dependency path")
            row={"category":group,"status":"UNREVIEWED_LITERAL_PATH"}
            cpu=re.match(r"/sys/devices/system/cpu/cpu([0-9]+)(?:/|$)",path)
            platform=re.match(r"/sys/devices/platform/([0-9a-fA-F]+)\.([A-Za-z0-9_]+)(?:/|$)",path)
            if cpu:
                idx=int(cpu[1])
                row.update(cpu_index=idx,status=("CPU_INDEX_OUTSIDE_TARGET_LIMIT" if idx>=int(limit)
                    else "CPU_NODE_TEXT_MATCH" if idx in cpu_ids else "CPU_NODE_NOT_OBSERVED"))
            elif platform:
                address=int(platform[1],16)
                exact=nodes.get((platform[2].lower(),address),[])
                same_address=sorted(name for name,addr in nodes if addr==address)
                row.update(status=("DT_NODE_NAME_ADDRESS_TEXT_MATCH" if exact else
                    "DT_ADDRESS_ONLY_TEXT_MATCH" if same_address else "DT_ADDRESS_NOT_OBSERVED"),
                    address=hex(address),node_name=platform[2],same_address_node_names=same_address)
            if "nanohub" in path.lower():
                row.update(status="NANOHUB_CONFIG_REVIEW",
                           config_hints={k:settings.get(k,"UNOBSERVED") for k in
                           ("CONFIG_NANOHUB","CONFIG_PIXEL_WATCH_NANOHUB","CONFIG_SENSORS_SSP")})
            elif path.startswith("/sys/module/bcmdhd/"):
                row.update(status="BCMDHD_CONFIG_REVIEW",
                           config_hints={k:settings.get(k,"UNOBSERVED") for k in
                           ("CONFIG_BCMDHD","CONFIG_BCMDHD_SDIO")})
            observations[path]=row
    return {"status":"TARGET_METADATA_CORRELATION_ONLY","dts_sha256":sha(dts),
            "config_sha256":sha(config),"cpu_node_ids":cpu_ids,"configured_cpu_limit":int(limit),
            "observations":observations,"runtime_sysfs_verified":False,
            "hardware_compatible_verified":False,"commands_executed":False,"safe_to_flash":False}


def compare_hardware_rc_sources(rows,literals,scan,partitions,source):
    from r800_wear51_boot_defaults import partition_base,STOCK_IMPORT_PATHS
    checkout_sha(source)
    if (set(rows)!={"system","vendor"} or literals["source_sha"]!=source or
            partitions["source_sha"]!=source or scan["source_sha"]!=source or
            literals["factory_sha256"]!=partitions["factory_sha256"] or
            scan["status"]!="VIRT_WEAR51_DERIVED_BORINGSSL_REGULAR_RC_IMPORT_SCAN_ONLY" or
            scan["original_import_failures_observed"]!={p:"No such file or directory" for p in STOCK_IMPORT_PATHS[2:4]} or
            scan["hardware_unknown_import_path_expansion_observed"] is not True or
            scan["derived_boringssl_regular_open_failure_observed"] is not False or
            scan["disk_hash_unchanged"] is not True or scan["safe_to_flash"] is not False or
            literals["effective_property_values_verified"] is not False):
        raise ValueError("Same-head original hardware inventory and parser comparison required")
    partition_rows={}
    for name,row in partitions["partitions"].items():
        base=partition_base(name)
        if base in partition_rows:
            raise ValueError("Ambiguous original partition identity")
        partition_rows[base]=row
    names={}
    for base,row in sorted(rows.items()):
        if (row["status"]!="ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY" or
                row["partition"]!=base or row["source_sha"]!=source or
                row["factory_sha256"]!=partitions["factory_sha256"] or
                row["image_sha256"]!=partition_rows[base]["image_sha256"] or
                set(row["directories"])!=set(HARDWARE_RC_DIRS[base]) or
                any(row.get(k) is not False for k in ("effective_ro_hardware_verified",
                    "hardware_rc_selected","r800_hardware_compatible","safe_to_flash"))):
            raise ValueError("Original hardware RC provenance mismatch")
        names[base]=sorted({entry["filename_suffix"] for directory in row["directories"].values()
                            for entry in directory["candidates"].values()})
    repo=Path(__file__).resolve().parents[1]
    dts=(repo/"src/dt/r800.dts").read_bytes()
    config=(repo/"src/kernel/r800.config").read_bytes()
    target_hints={}
    for directory,entry in rows["vendor"]["directories"].items():
        for name,candidate in entry["candidates"].items():
            if "dependency_hints" in candidate:
                target_hints[directory.rstrip("/")+"/"+name]=hardware_rc_target_hints(
                    candidate["dependency_hints"],dts,config)
    checkout_sha(source)
    return {"status":"ORIGINAL_HARDWARE_RC_SOURCES_COMPARED_ONLY","target_metadata_hints":target_hints,"source_sha":source,
            "factory_sha256":partitions["factory_sha256"],"partition_inventory":rows,
            "filename_suffix_candidates":names,
            "boot_header_hardware_candidates":literals["boot_header_hardware_candidates"],
            "build_prop_hardware_candidates":{k:literals["literal_candidates"][k]
                                               for k in ("ro.hardware","ro.boot.hardware")},
            "observed_unknown_import_paths":list(STOCK_IMPORT_PATHS[2:4]),
            "effective_ro_hardware_verified":False,"hardware_rc_selected":False,
            "r800_hardware_compatible":False,"import_closure_verified":False,"safe_to_flash":False}
