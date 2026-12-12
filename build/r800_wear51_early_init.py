#!/usr/bin/env python3
"""Bounded lexical inventory of donor early-init, and narrow AVC classification."""
import re
from collections import Counter
from pathlib import Path

from r800_wear51_boot_script import BOOT_RC,MAX_RC,boot_script_entries,lexical_hints,sha
from r800_wear51_boot_defaults import read_private

CONTEXT_NAMES=("plat_file_contexts","system_ext_file_contexts",
               "product_file_contexts","vendor_file_contexts")


def vendor_context_denials(lines):
    counts=Counter()
    for line in lines:
        if not (b"avc:" in line and b"denied" in line and
                b"scontext=u:r:vendor_init:s0" in line and
                b"tcontext=u:object_r:rootfs:s0" in line and
                b"tclass=file" in line and b"permissive=0" in line):
            continue
        if not re.search(rb"\{\s*read\s*\}",line.replace(b'"',b"")):
            continue
        for name in CONTEXT_NAMES:
            if b'name="'+name.encode()+b'"' in line:
                counts[name]+=1
    return dict(sorted(counts.items()))


def early_init_lexical(raw):
    lexical_hints(raw)
    lines=raw.decode("utf-8").splitlines()
    blocks=[]
    block=None
    continued=False
    for i,line in enumerate(lines,1):
        previous=continued
        continued=line.rstrip().endswith("\\")
        stripped=line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace() and not previous:
            block=None
            if stripped=="on early-init" and not continued:
                block={"trigger_line":i,"commands":[]}
                blocks.append(block)
            continue
        if block is None:
            continue
        if len(block["commands"])>=512:
            raise ValueError("Early-init command budget exceeded")
        tokens=stripped.split()
        command=tokens[0] if not previous and not continued and re.fullmatch(r"[a-zA-Z0-9_]+",tokens[0]) else None
        block["commands"].append({"line":i,"command":command,"line_sha256":sha(line.encode("utf-8")),
                                  "continuation_review":previous or continued})
    if not blocks:
        raise ValueError("Original early-init action not found")
    return {"blocks":blocks,"source_sha256":sha(raw),"lexical_only":True,
            "action_execution_mapping_verified":False,"commands_approved":False,"safe_to_flash":False}


def inspect_original_action(report,root,bootstrap,observation,source):
    if (observation.get("source_sha")!=source or report.get("source_sha")!=source or
            observation.get("status")!="VIRT_WEAR51_EARLY_INIT_EXECUTION_BOUNDARY_ONLY" or
            observation.get("early_init_execution_boundary_observed") is not True or
            observation.get("safe_to_flash") is not False):
        raise ValueError("Same-head early-init execution evidence required")
    boot_script_entries(report,root,bootstrap)
    raw=read_private(Path(root),"init.rc",report["sha256"],report["bytes"],limit=MAX_RC)
    result=early_init_lexical(raw)
    if not any(row["trigger_line"]==15 for row in result["blocks"]):
        raise ValueError("Expected donor early-init source line not found")
    return {**result,"status":"ORIGINAL_EARLY_INIT_LEXICAL_ACTION_INVENTORY_ONLY",
            "source_sha":source,"source_path":BOOT_RC,"observed_trigger_line":15}
