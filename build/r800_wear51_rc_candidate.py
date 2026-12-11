#!/usr/bin/env python3
"""Audit the isolated target RC fixture and inventory legacy RC directives."""
from collections import Counter
import hashlib
from pathlib import Path
import re

from r800_graphics_donor_binding import checkout_sha
from r800_kernel_preflight import PINNED_BASE

FIXTURE="tests/fixtures/wear51/init.r800.rc"
LEGACY="src/vendor/etc/init/init.r800.rc"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_bounded(repo,name):
    path=Path(repo)/name
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=512*1024:
        raise ValueError("Invalid RC audit input")
    return path.read_bytes()


def validate_inert_fixture(raw):
    """Only plain ASCII comments and blank lines; no RC syntax may be active."""
    if not isinstance(raw,bytes) or not 0<len(raw)<=4096:
        raise ValueError("Invalid inert fixture size")
    text=raw.decode("ascii")
    if any(ord(ch)<32 and ch!="\n" for ch in text) or "\\" in text or not text.endswith("\n"):
        raise ValueError("Unsafe fixture encoding or continuation")
    if any(line and not re.fullmatch(r"#[ -~]*",line) for line in text.splitlines()):
        raise ValueError("Fixture contains executable or ambiguous syntax")
    return {"sha256":sha(raw),"bytes":len(raw),"active_directive_count":0,
            "comment_only_verified":True}


def legacy_directives(raw):
    """Inventory lexical records only; retain line hashes, not copied commands."""
    if not isinstance(raw,bytes) or not 0<len(raw)<=512*1024 or b"\0" in raw:
        raise ValueError("Invalid legacy RC input")
    text=raw.decode("utf-8")
    rows=[]
    section="UNRESOLVED"
    continued=False
    for number,line in enumerate(text.splitlines(),1):
        previous=continued
        continued=line.rstrip().endswith("\\")
        stripped=line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        token=stripped.split()[0]
        if previous or continued:
            kind="CONTINUATION_REVIEW"
        elif not line[0].isspace():
            section=token if token in ("on","service","import") else "UNRESOLVED"
            kind="SECTION_"+section.upper()
        elif section=="service":
            kind="SERVICE_OPTION_REVIEW"
        elif section=="on":
            kind={"write":"KERNEL_WRITE_REVIEW","mount_all":"PARTITION_MOUNT_REVIEW",
                  "start":"SERVICE_START_REVIEW","chmod":"PERMISSION_REVIEW",
                  "chown":"PERMISSION_REVIEW","mkdir":"DIRECTORY_REVIEW"}.get(token,"ACTION_REVIEW")
        else:
            kind="UNRESOLVED_DIRECTIVE_REVIEW"
        rows.append({"line":number,"kind":kind,"line_sha256":sha(line.encode("utf-8")),
                     "approved_for_wear51":False})
        if len(rows)>2048:
            raise ValueError("Legacy directive budget exceeded")
    return {"sha256":sha(raw),"bytes":len(raw),"records":rows,
            "counts":dict(sorted(Counter(r["kind"] for r in rows).items())),
            "lexical_only":True}


def candidate_report(matrix,fixture,legacy,source):
    if (matrix.get("source_sha")!=source or matrix.get("kernel_base_sha")!=PINNED_BASE or
            matrix.get("status")!="R800_RC_ADAPTATION_REVIEW_ONLY" or
            matrix.get("approved_reference_count")!=0 or
            any(matrix.get(k) is not False for k in ("safe_to_flash","rc_generated","runtime_verified","commands_executed"))):
        raise ValueError("Same-head non-executable review matrix required")
    decisions=Counter()
    for rows in matrix["rows"].values():
        for row in rows.values():
            if row.get("approved_for_rc") is not False:
                raise ValueError("Unapproved matrix references only")
            decisions[row["decision"]]+=1
    if not decisions or dict(decisions)!=matrix["counts"] or sum(decisions.values())!=matrix["total_references"]:
        raise ValueError("Review matrix count mismatch")
    if not decisions["EXCLUDE_TARGET_CPU_CONFLICT"] or not decisions["REPLACE_WITH_TARGET_SENSOR_STACK"]:
        raise ValueError("Expected target conflict review is missing")
    return {"status":"ISOLATED_COMMENT_ONLY_R800_RC_FIXTURE_REVIEW",
            "source_sha":source,"factory_sha256":matrix["factory_sha256"],
            "kernel_base_sha":PINNED_BASE,"project_patch_sha256":matrix["project_patch_sha256"],
            "candidate_path":FIXTURE,"candidate":validate_inert_fixture(fixture),
            "legacy_path":LEGACY,"legacy_review":legacy_directives(legacy),
            "donor_reference_count":matrix["total_references"],
            "approved_reference_count":0,"production_rc_replaced":False,
            "candidate_packaged":False,"android_init_parser_verified":False,
            "commands_executed":False,"runtime_verified":False,"safe_to_flash":False}


def inspect_candidate(matrix,source,repo):
    checkout_sha(source)
    fixture=read_bounded(repo,FIXTURE)
    legacy=read_bounded(repo,LEGACY)
    result=candidate_report(matrix,fixture,legacy,source)
    if read_bounded(repo,FIXTURE)!=fixture or read_bounded(repo,LEGACY)!=legacy:
        raise ValueError("RC audit input changed")
    checkout_sha(source)
    return result
