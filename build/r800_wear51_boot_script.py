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
