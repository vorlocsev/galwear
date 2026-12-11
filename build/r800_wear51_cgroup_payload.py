#!/usr/bin/env python3
"""Private exact donor Cgroups JSON payload on a separate diagnostic EXT4 disk."""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from r800_graphics_donor_binding import checkout_sha
from r800_wear51_cgroup_intake import summarize_json,MAX_JSON,sha
from r800_framework_inventory import ext4_member
from r800_wear51_sm_labeled_image import read_original_xattr,inspect_ext4_features,stream_sha256
from r800_wear51_boot_defaults import verify_disk_pin
from r800_wear51_init_payload import SIZE

ORIGINS={
    "system":{"/system/etc/cgroups.json":"/system/etc/cgroups.json",
              "/system/etc/task_profiles.json":"/system/etc/task_profiles.json"},
    "vendor":{"/vendor/etc/task_profiles.json":"/etc/task_profiles.json"},
}
PIN=re.compile(r"[0-9a-f]{64}")


def private_write(path,raw):
    with path.open("xb") as f:
        f.write(raw)
    path.chmod(0o400)


def private_read(root,name,limit):
    path=Path(root)/name
    if path.is_symlink() or not path.is_file() or path.stat().st_mode&0o222 or not 0<path.stat().st_size<=limit:
        raise ValueError("Invalid private Cgroups member")
    return path.read_bytes()


def stage_original_members(tool,image,scratch,output,base,source,pin,factory,inventory):
    """Caller verifies private partition hash before and after this operation."""
    checkout_sha(source)
    if os.geteuid()==0 or base not in ORIGINS or not PIN.fullmatch(pin) or not PIN.fullmatch(factory):
        raise ValueError("Private pinned original partition required")
    root=Path(output)
    root.mkdir(mode=0o700,exist_ok=False)
    rows={}
    for i,(target,origin) in enumerate(ORIGINS[base].items()):
        entry=inventory["members"][origin]
        if entry["status"]!="JSON_STRUCTURE_OBSERVED":
            raise ValueError("Recognized original JSON required")
        raw=ext4_member(tool,image,origin,MAX_JSON,scratch)
        if raw is None or {"status":"JSON_STRUCTURE_OBSERVED",**summarize_json(raw,Path(origin).name)}!=entry:
            raise ValueError("Original JSON inventory mismatch")
        context,label=read_original_xattr(tool,image,origin,stat.S_IFREG,scratch)
        private_write(root/f"member-{i}",raw)
        private_write(root/f"label-{i}",label)
        rows[target]={"source_path":origin,"sha256":sha(raw),"bytes":len(raw),
                      "context":context,"xattr_sha256":sha(label)}
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_CGROUP_JSON_MEMBERS_ONLY","source_sha":source,
            "partition":base,"partition_sha256":pin,"factory_sha256":factory,
            "rows":rows,"safe_to_flash":False}


def member_inputs(report,root,base,source):
    staged=report["cgroup_private_payload"]
    if (report.get("source_sha")!=source or report.get("partition")!=base or
            report.get("status")!="ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY" or
            report.get("safe_to_flash") is not False or
            staged.get("status")!="PRIVATE_ORIGINAL_CGROUP_JSON_MEMBERS_ONLY" or
            staged.get("source_sha")!=source or staged.get("partition")!=base or
            staged.get("partition_sha256")!=report["image_sha256"] or
            staged.get("factory_sha256")!=report["factory_sha256"] or
            staged.get("safe_to_flash") is not False or set(staged["rows"])!=set(ORIGINS[base])):
        raise ValueError("Same-head private Cgroups JSON evidence required")
    rows={}
    for i,(target,origin) in enumerate(ORIGINS[base].items()):
        row=staged["rows"][target]
        raw=private_read(root,f"member-{i}",MAX_JSON)
        label=private_read(root,f"label-{i}",256)
        if (row["source_path"]!=origin or row["sha256"]!=sha(raw) or row["bytes"]!=len(raw) or
                row["xattr_sha256"]!=sha(label) or row["context"]!=label.rstrip(b"\0").decode("ascii") or
                not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or
                report["cgroup_config_inventory"]["members"][origin]!={"status":"JSON_STRUCTURE_OBSERVED",
                    **summarize_json(raw,Path(origin).name)}):
            raise ValueError("Private Cgroups payload identity mismatch")
        rows[target]=(raw,label,row)
    return rows


def verify_control(control,scan,build,source):
    paths={p for group in ORIGINS.values() for p in group}
    if (any(r.get("source_sha")!=source or r.get("safe_to_flash") is not False for r in (control,scan,build)) or
            control.get("status")!="PRIVATE_DERIVED_INERT_VENDOR_RC_EXT4_READBACK_ONLY" or
            scan.get("status")!="VIRT_WEAR51_INERT_R800_ROOT_VENDOR_DIRECT_IMPORT_SCAN_ONLY" or
            scan.get("image_sha256")!=control["image_sha256"] or scan.get("original_import_failures_observed")!={} or
            scan.get("disk_hash_unchanged") is not True or
            build.get("status")!="VIRT_CGROUPS_KERNEL_COMPILE_AND_GENERIC_BASELINE_ONLY" or
            build["control"]["compiled_kernel_sha256"]!=scan["kernel_sha256"] or
            build["control"]["config_sha256"]!=scan["config_sha256"] or
            build["variant"].get("profile")!="compat-policy-block-cgroups" or
            build["variant"].get("cgroups_profile") is not True or
            build["baseline"].get("status")!="VIRT_EMBEDDED_PID1_BOOT_ONLY" or
            build["baseline"].get("generic_kernel_sha256")!=build["variant"]["compiled_kernel_sha256"] or
            control.get("all_declared_members_readback_verified") is not True or
            paths&(set(control["members"])|set(control["source_inode_labels"])) or
            not all(str(Path(p).parent) in control["source_inode_labels"] for p in paths)):
        raise ValueError("Exact direct import and separate Cgroups kernel controls required")
    return True


def stage_disk(image,control,scan,build,reports,private_root,output,source):
    checkout_sha(source)
    verify_control(control,scan,build,source)
    if set(reports)!=set(ORIGINS) or any(r["factory_sha256"]!=control["factory_sha256"] for r in reports.values()):
        raise ValueError("Same factory Cgroups inputs required")
    entries={}
    for base,row in reports.items():
        entries.update(member_inputs(row,Path(private_root)/base,base,source))
    if os.geteuid()==0:
        raise ValueError("Non-root private disk staging required")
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
    with tempfile.TemporaryDirectory(prefix="cgroups-json-",dir=output) as temp:
        work=Path(temp)
        commands=[]
        for i,(target,(raw,label,row)) in enumerate(sorted(entries.items())):
            info=call("debugfs","-R","stat "+target,disk)
            if b"File not found" not in info.stderr or b"Inode:" in info.stdout:
                raise ValueError("Cgroups fixture path already exists or absence unverified")
            payload,attr=work/f"payload-{i}",work/f"label-{i}"
            payload.write_bytes(raw)
            attr.write_bytes(label)
            commands.extend((f"write {payload} {target}",f"ea_set -f {attr} {target} security.selinux",
                             f"set_inode_field {target} uid 0",f"set_inode_field {target} gid 0",
                             f"set_inode_field {target} mode 0100444"))
        plan=work/"commands"
        plan.write_text("\n".join(commands)+"\n")
        call("debugfs","-w","-f",plan,disk)
        call("e2fsck","-f","-n",disk)
        if inspect_ext4_features(call("dumpe2fs","-h",disk).stdout.decode("ascii"))!=inspect_ext4_features(
                call("dumpe2fs","-h",image).stdout.decode("ascii")):
            raise ValueError("EXT4 features changed")
        labels={**control["source_inode_labels"],**{p:{"context":row["context"],"xattr_sha256":row["xattr_sha256"]}
                for p,(_,_,row) in entries.items()}}
        members={**control["members"],**{p:{"sha256":sha(raw),"bytes":len(raw),"mode":0o444}
                 for p,(raw,_,_) in entries.items()}}
        for i,(path,label) in enumerate(sorted(labels.items())):
            member=members.get(path)
            mode=member["mode"] if member else 0o755
            context,blob=read_original_xattr(tools["debugfs"],disk,path,
                (stat.S_IFREG if member else stat.S_IFDIR)|mode,work)
            info=call("debugfs","-R","stat "+path,disk).stdout.decode("ascii")
            if (context!=label["context"] or sha(blob)!=label["xattr_sha256"] or
                    not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info) or
                    not re.search(r"Mode:\s+0*"+format(mode,"o")+r"(?:\s|$)",info)):
                raise ValueError("Cgroups disk inode metadata mismatch: "+path)
            if member:
                dest=work/f"readback-{i}"
                call("debugfs","-R",f"dump {path} {dest}",disk)
                if dest.stat().st_size!=member["bytes"] or sha(dest.read_bytes())!=member["sha256"]:
                    raise ValueError("Cgroups disk member mismatch: "+path)
                dest.unlink()
    disk.chmod(0o400)
    with disk.open("rb") as stream:
        pin=stream_sha256(stream)
    verify_disk_pin(disk,pin,SIZE)
    verify_disk_pin(image,control["image_sha256"],SIZE)
    for base,row in reports.items():
        if any(entries[p]!=v for p,v in member_inputs(row,Path(private_root)/base,base,source).items()):
            raise ValueError("Original Cgroups inputs changed")
    if pin==control["image_sha256"]:
        raise ValueError("Expected separate diagnostic disk")
    checkout_sha(source)
    return {"status":"PRIVATE_DERIVED_ORIGINAL_CGROUP_JSON_EXT4_READBACK_ONLY","source_sha":source,
            "factory_sha256":control["factory_sha256"],"control_image_sha256":control["image_sha256"],
            "image_sha256":pin,"image_bytes":SIZE,"added_paths":sorted(entries),
            "source_inode_labels":labels,"members":members,
            "source_partitions":{k:r["image_sha256"] for k,r in reports.items()},
            "diagnostic_kernel_sha256":build["variant"]["compiled_kernel_sha256"],
            "diagnostic_config_sha256":build["variant"]["config_sha256"],
            "control_disk_unchanged":True,"all_declared_members_readback_verified":True,
            "original_json_guest_read_verified":False,"cgroup_setup_runtime_verified":False,
            "effective_donor_merge_verified":False,"cgroup_v2_freezer_verified":False,"safe_to_flash":False}


def verify_payload_delta(control,disk,build,source):
    paths={p for group in ORIGINS.values() for p in group}
    if (disk.get("status")!="PRIVATE_DERIVED_ORIGINAL_CGROUP_JSON_EXT4_READBACK_ONLY" or
            disk.get("source_sha")!=source or disk.get("factory_sha256")!=control["factory_sha256"] or
            disk.get("control_image_sha256")!=control["image_sha256"] or
            disk.get("image_sha256")==control["image_sha256"] or not PIN.fullmatch(disk.get("image_sha256","")) or
            disk.get("image_bytes")!=control["image_bytes"] or disk.get("added_paths")!=sorted(paths) or
            disk.get("diagnostic_kernel_sha256")!=build["variant"]["compiled_kernel_sha256"] or
            disk.get("diagnostic_config_sha256")!=build["variant"]["config_sha256"] or
            disk.get("control_disk_unchanged") is not True or disk.get("all_declared_members_readback_verified") is not True or
            any(disk.get(k) is not False for k in ("safe_to_flash","original_json_guest_read_verified",
                "cgroup_setup_runtime_verified","effective_donor_merge_verified","cgroup_v2_freezer_verified"))):
        raise ValueError("Unexpected Cgroups payload disk delta")
    for key in ("members","source_inode_labels"):
        before,after=control[key],disk[key]
        if set(after)!=set(before)|paths or any(after[p]!=row for p,row in before.items()):
            raise ValueError("Unexpected Cgroups payload inventory delta")
    expected={"/system/etc/cgroups.json":"cgroup_desc_file",
              "/system/etc/task_profiles.json":"task_profiles_file",
              "/vendor/etc/task_profiles.json":"vendor_task_profiles_file"}
    for path in paths:
        member,label=disk["members"][path],disk["source_inode_labels"][path]
        if (member["mode"]!=0o444 or not 0<member["bytes"]<=MAX_JSON or not PIN.fullmatch(member["sha256"]) or
                label["context"]!="u:object_r:"+expected[path]+":s0" or not PIN.fullmatch(label["xattr_sha256"])):
            raise ValueError("Unexpected original Cgroups payload metadata")
    return True
