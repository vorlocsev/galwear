#!/usr/bin/env python3
"""Stage a separate, nonbootable vendor RC fixture with original inode label evidence."""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from r800_graphics_donor_binding import checkout_sha
from r800_wear51_sm_labeled_image import sha, read_original_xattr, inspect_ext4_features
from r800_wear51_boot_defaults import verify_disk_pin
from r800_wear51_rc_candidate import FIXTURE, read_bounded, validate_inert_fixture
from r800_wear51_init_payload import SIZE

ORIGINS={
    "/vendor/etc":"/etc",
    "/vendor/etc/init":"/etc/init",
    "/vendor/etc/init/hw":"/etc/init/hw",
    "/vendor/etc/init/hw/init.unknown.rc":"/etc/init/hw/init.exynos9110.rc",
}
TARGET=list(ORIGINS)[-1]


def stage_vendor_labels(tool,image,scratch,output,source,pin,factory):
    """Caller owns the private, hash-verified original Vendor snapshot."""
    checkout_sha(source)
    if os.geteuid()==0 or not all(re.fullmatch(r"[a-f0-9]{64}",p) for p in (pin,factory)):
        raise ValueError("Private pinned vendor snapshot required")
    root=Path(output)
    root.mkdir(mode=0o700,exist_ok=False)
    rows={}
    for i,(target,origin) in enumerate(ORIGINS.items()):
        context,raw=read_original_xattr(tool,image,origin,
            stat.S_IFREG if target==TARGET else stat.S_IFDIR,scratch)
        name=f"label-{i}"
        path=root/name
        with path.open("xb") as f:
            f.write(raw)
        path.chmod(0o400)
        rows[target]={"source_path":origin,"context":context,"xattr_sha256":sha(raw),"private_file":name}
    checkout_sha(source)
    return {"status":"ORIGINAL_VENDOR_RC_LABELS_ONLY","source_sha":source,"vendor_sha256":pin,
            "factory_sha256":factory,"rows":rows,"safe_to_flash":False}


def label_inputs(report,root,source,pin,factory):
    if (report.get("status")!="ORIGINAL_VENDOR_RC_LABELS_ONLY" or report.get("source_sha")!=source or
            report.get("vendor_sha256")!=pin or report.get("factory_sha256")!=factory or
            report.get("safe_to_flash") is not False or set(report["rows"])!=set(ORIGINS)):
        raise ValueError("Same-head original Vendor label evidence required")
    result={}
    for i,(target,origin) in enumerate(ORIGINS.items()):
        row=report["rows"][target]
        name=f"label-{i}"
        path=Path(root)/name
        if (row["source_path"]!=origin or row["private_file"]!=name or
                path.is_symlink() or not path.is_file() or path.stat().st_mode&0o222 or
                not 1<=path.stat().st_size<=256):
            raise ValueError("Invalid private vendor label")
        raw=path.read_bytes()
        if sha(raw)!=row["xattr_sha256"] or raw.rstrip(b"\0").decode("ascii")!=row["context"]:
            raise ValueError("Original Vendor label mismatch")
        result[target]=raw
    return result


def verify_new_paths(control):
    if (control.get("status")!="PRIVATE_DERIVED_BORINGSSL_REGULAR_RC_EXT4_READBACK_ONLY" or
            control.get("safe_to_flash") is not False or control.get("android_init_started") is not False or
            control.get("all_original_members_readback_verified") is not True or control.get("symlinks")!={} or
            "/vendor" not in control["source_inode_labels"]):
        raise ValueError("Expected read-only regular BoringSSL control disk")
    if set(ORIGINS)&(set(control["source_inode_labels"])|set(control["members"])):
        raise ValueError("Vendor fixture overlaps control disk")
    return True


def stage_vendor_fixture(image,control,scan,candidate,vendor,labels_root,output,source,repo):
    checkout_sha(source)
    verify_new_paths(control)
    if (any(row.get("source_sha")!=source for row in (control,scan,candidate,vendor)) or
            scan.get("status")!="VIRT_WEAR51_INERT_R800_RC_ROOT_IMPORT_SCAN_ONLY" or
            scan.get("image_sha256")!=control["image_sha256"] or
            scan.get("original_import_failures_observed")!={TARGET:"No such file or directory"} or
            scan.get("disk_hash_unchanged") is not True or scan.get("safe_to_flash") is not False or
            candidate.get("status")!="ISOLATED_COMMENT_ONLY_R800_RC_FIXTURE_REVIEW" or
            candidate.get("safe_to_flash") is not False or vendor.get("partition")!="vendor" or
            any(row.get("factory_sha256")!=control["factory_sha256"] for row in (candidate,vendor))):
        raise ValueError("Same-head root import and original Vendor controls required")
    raw=read_bounded(repo,FIXTURE)
    if candidate["candidate"]!=validate_inert_fixture(raw) or scan.get("candidate_rc_sha256")!=sha(raw):
        raise ValueError("Inert candidate bytes changed")
    labels=label_inputs(vendor["vendor_fixture_labels"],labels_root,source,vendor["image_sha256"],vendor["factory_sha256"])
    expected=vendor["directories"]["/etc/init/hw"]["candidates"]["init.exynos9110.rc"]
    if sha(labels[TARGET])!=expected["xattr_sha256"]:
        raise ValueError("Original vendor RC file label differs from inventory")
    if os.geteuid()==0:
        raise ValueError("Non-root private staging required")
    verify_disk_pin(image,control["image_sha256"],SIZE)
    output=Path(output)
    if re.search(r'[\s"\\]',str(output)):
        raise ValueError("Unsafe workspace")
    output.mkdir(mode=0o700,exist_ok=False)
    disk=output/"init-defaults.ext4"
    with disk.open("xb") as dst,Path(image).open("rb") as src:
        shutil.copyfileobj(src,dst,1024*1024)
    disk.chmod(0o400)
    verify_disk_pin(disk,control["image_sha256"],SIZE)
    disk.chmod(0o600)
    tools={n:shutil.which(n) for n in ("debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()):
        raise ValueError("EXT4 tools required")
    def call(name,*args):
        return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
    with tempfile.TemporaryDirectory(prefix="vendor-fixture-",dir=output) as temp:
        work=Path(temp)
        payload=work/"fixture.rc"
        payload.write_bytes(raw)
        commands=[]
        for i,(target,label) in enumerate(labels.items()):
            # Check actual absence, not merely absence from the declared inventory.
            info=call("debugfs","-R","stat "+target,disk)
            if b"File not found" not in info.stderr or b"Inode:" in info.stdout:
                raise ValueError("Vendor fixture path already exists or absence unverified: "+target)
            file=work/f"label-{i}"
            file.write_bytes(label)
            mode=(stat.S_IFREG|0o444) if target==TARGET else (stat.S_IFDIR|0o755)
            commands.append(f"write {payload} {target}" if target==TARGET else f"mkdir {target}")
            commands.extend((f"ea_set -f {file} {target} security.selinux",
                             f"set_inode_field {target} uid 0",f"set_inode_field {target} gid 0",
                             f"set_inode_field {target} mode 0{mode:o}"))
        plan=work/"commands"
        plan.write_text("\n".join(commands)+"\n")
        call("debugfs","-w","-f",plan,disk)
        call("e2fsck","-f","-n",disk)
        if inspect_ext4_features(call("dumpe2fs","-h",disk).stdout.decode("ascii"))!=inspect_ext4_features(
                call("dumpe2fs","-h",image).stdout.decode("ascii")):
            raise ValueError("Fixture EXT4 features changed")
        all_labels={**control["source_inode_labels"],**{p:{"context":v.rstrip(b"\0").decode("ascii"),
                    "xattr_sha256":sha(v)} for p,v in labels.items()}}
        all_members={**control["members"],TARGET:{"sha256":sha(raw),"bytes":len(raw),"mode":0o444}}
        for i,(path,label) in enumerate(sorted(all_labels.items())):
            member=all_members.get(path)
            mode=member["mode"] if member else 0o755
            context,blob=read_original_xattr(tools["debugfs"],disk,path,
                (stat.S_IFREG if member else stat.S_IFDIR)|mode,work)
            info=call("debugfs","-R","stat "+path,disk).stdout.decode("ascii")
            if (context!=label["context"] or sha(blob)!=label["xattr_sha256"] or
                    not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info) or
                    not re.search(r"Mode:\s+0*"+format(mode,"o")+r"(?:\s|$)",info)):
                raise ValueError("Fixture inode metadata mismatch: "+path)
            if member:
                target=work/f"readback-{i}"
                call("debugfs","-R",f"dump {path} {target}",disk)
                if target.stat().st_size!=member["bytes"] or sha(target.read_bytes())!=member["sha256"]:
                    raise ValueError("Fixture member mismatch: "+path)
                target.unlink()
    disk.chmod(0o400)
    from r800_wear51_sm_labeled_image import stream_sha256
    with disk.open("rb") as f:
        pin=stream_sha256(f)
    verify_disk_pin(disk,pin,SIZE)
    verify_disk_pin(image,control["image_sha256"],SIZE)
    if pin==control["image_sha256"] or read_bounded(repo,FIXTURE)!=raw:
        raise ValueError("Expected isolated disk delta")
    checkout_sha(source)
    return {"status":"PRIVATE_DERIVED_INERT_VENDOR_RC_EXT4_READBACK_ONLY","source_sha":source,
            "factory_sha256":control["factory_sha256"],"original_vendor_sha256":vendor["image_sha256"],
            "control_image_sha256":control["image_sha256"],"image_sha256":pin,"image_bytes":SIZE,
            "added_fixture_paths":list(ORIGINS),"source_inode_labels":all_labels,"members":all_members,
            "candidate_sha256":sha(raw),"control_disk_unchanged":True,"all_declared_members_readback_verified":True,
            "android_init_parser_verified":False,"commands_executed":False,"safe_to_flash":False}


def verify_fixture_delta(control,variant,raw):
    """Check declared delta; the staging routine independently reads every declared inode."""
    verify_new_paths(control)
    validate_inert_fixture(raw)
    if (variant.get("status")!="PRIVATE_DERIVED_INERT_VENDOR_RC_EXT4_READBACK_ONLY" or
            variant.get("source_sha")!=control["source_sha"] or
            variant.get("factory_sha256")!=control["factory_sha256"] or
            variant.get("control_image_sha256")!=control["image_sha256"] or
            variant.get("image_sha256")==control["image_sha256"] or
            not re.fullmatch(r"[a-f0-9]{64}",variant.get("image_sha256","")) or
            variant.get("image_bytes")!=control["image_bytes"] or
            variant.get("added_fixture_paths")!=list(ORIGINS) or
            variant.get("candidate_sha256")!=sha(raw) or
            variant.get("members")!={**control["members"],TARGET:{"sha256":sha(raw),"bytes":len(raw),"mode":0o444}} or
            variant.get("control_disk_unchanged") is not True or
            variant.get("all_declared_members_readback_verified") is not True or
            any(variant.get(k) is not False for k in ("safe_to_flash","commands_executed","android_init_parser_verified"))):
        raise ValueError("Unexpected vendor fixture disk delta")
    labels=variant["source_inode_labels"]
    if set(labels)!=set(control["source_inode_labels"])|set(ORIGINS) or any(
            labels[p]!=v for p,v in control["source_inode_labels"].items()):
        raise ValueError("Unexpected vendor fixture label delta")
    for p in ORIGINS:
        if (labels[p].get("context")!="u:object_r:vendor_configs_file:s0" or
                not re.fullmatch(r"[a-f0-9]{64}",labels[p].get("xattr_sha256",""))):
            raise ValueError("Unexpected vendor fixture label evidence")
    return True
