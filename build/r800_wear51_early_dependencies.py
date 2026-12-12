#!/usr/bin/env python3
"""Read-only inventory of first early-init dependencies; no APEX activation."""
import re
import stat
from pathlib import Path

from r800_framework_inventory import ext4_member
from r800_pixel_runtime_layout import list_directory
from r800_wear51_boot_script import lexical_hints,MAX_RC,BOOT_RC,inspect_zygote_candidate_inode
from r800_wear51_sm_labeled_image import sha,read_original_xattr

SERVICES={"apexd-bootstrap","apexd","ueventd","apexd-snapshotde"}
BINARIES=("apexd","linkerconfig","ueventd")
RC_DIRS=("/system/etc/init","/system/etc/init/hw","/etc/init","/etc/init/hw")
MAX_BINARY=32*1024*1024


def service_candidates(raw):
    return [r for r in lexical_hints(raw)["literal_service_executable_candidates"]
            if r["name"] in SERVICES]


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
    for directory in ("/system/bin","/bin"):
        listing=list_directory(tool,image,directory)
        dirs[directory]=listing["status"]
        for name in BINARIES:
            path=directory+"/"+name
            entry=listing["entries"].get(name)
            if entry is None:
                binaries[path]={"status":"ABSENT_AT_LISTED_PATH"}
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
