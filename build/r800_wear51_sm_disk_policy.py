#!/usr/bin/env python3
"""Compare original policy and verified donor EXT4, without executing donor files."""
from pathlib import Path
import tempfile
import re
import subprocess
from r800_wear51_policy_boot import (verified_blob, verified_transition_contexts,
    inspect_init_transition, inspect_sm_prerequisites, inspect_ueventd_creation, inspect_dev_root_label)
from r800_wear51_sm_disk_transport import verify_config,verify_image,SIZE
from r800_qemu_selinux_transition import make_archive
from r800_qemu_readonly_disks import command
from r800_qemu_guest_abi import verify_baseline,read_bounded_json
from r800_qemu_rootfs_preflight import verify_archive
from r800_qemu_system_init import observe_boot,kernel_bytes
from r800_wear51_sm_labeled_image import sha,validate_path
from r800_qemu_user_init import HEARTBEAT_PREFIX

PREFIX=b"r800-sm-policy-disk:"
MOUNT=PREFIX+b" mount=PASS block-ro=1 ext4-ro=1 noexec=1"

def label_plan(report):
    labels=dict(report["platform_labels"])
    apex={p:row["context"] for p,row in report["original_apex_labels"].items()}
    if set(labels)&set(apex) or len(labels)!=report["platform_label_count"] or len(apex)!=report["apex_label_count"]:
        raise ValueError("Invalid original label inventory")
    labels.update(apex)
    if not 1<=len(labels)<=128 or labels.get("/system/bin/servicemanager")!="u:object_r:servicemanager_exec:s0":
        raise ValueError("Missing original executable context")
    for path,context in labels.items():
        validate_path(path)
        if len(path)>159 or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or len(context)>95 or len(path)+len(context)>202:
            raise ValueError("Invalid diagnostic label row")
    return dict(sorted(labels.items()))

def inspect_disk_labels(log,labels):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    expected=[MOUNT]+[PREFIX+b" path="+p.encode()+b" context="+v.encode() for p,v in labels.items()]
    expected.append(PREFIX+f" PASS count={len(labels)} domain=init enforcing=1".encode())
    if [l for l in lines if l.startswith(PREFIX)]!=expected:
        raise ValueError("Guest original EXT4 labels incomplete or incorrect")
    transition=b"r800-wear51-transition: tmpfs-dev=ready"
    complete=b"r800-sm-prereq: observation-complete"
    if not lines.index(MOUNT)<lines.index(transition)<lines.index(complete)<lines.index(expected[1]):
        raise ValueError("Unexpected original disk policy sequence")
    if any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:lines.index(expected[-1])]):
        raise ValueError("Heartbeat before guest label verification")
    return {"guest_selinux_labels_verified":True,"guest_label_count":len(labels),
            "mount_noexec_verified":True,"original_executable_launched":False}

def experiment(inventory,root,inputs,report,prior):
    result={"status":"REVIEW_REQUIRED","guest_selinux_labels_verified":False,
            "policy_loaded":False,"service_manager_started":False,"safe_to_flash":False}
    try:
        if (report.get("private_policy_comparison_staged") is not True or
                report.get("status")!="PRIVATE_SM_ORIGINAL_APEX_PLATFORM_LABELED_EXT4_READBACK_ONLY" or
                report.get("guest_transport",{}).get("status")!="VIRT_WEAR51_ORIGINAL_SM_EXT4_TRANSPORT_ONLY" or
                prior.get("status")!="VIRT_WEAR51_LABELED_DEV_BINDER_PREREQUISITES_ONLY"):
            raise ValueError("Verified original transport and enforcing Binder control required")
        image=root/"sm-original-payload.ext4"
        pin=report["image_sha256"]
        verify_image(image,pin)
        raw=verified_blob(inventory,root)
        contexts=verified_transition_contexts(inventory,root)
        if (contexts["platform_file_contexts_sha256"]!=report["platform_file_contexts_sha256"] or
                prior["policy_sha256"]!=sha(raw) or prior["source_sha"]!=inventory["source_sha"] or
                prior["factory_sha256"]!=inventory["factory_sha256"] or
                report["guest_transport"]["image_sha256"]!=pin):
            raise ValueError("Original policy and transport identities differ")
        labels=label_plan(report)
        manifest="".join(p+" "+v+"\n" for p,v in labels.items()).encode("ascii")
        if len(manifest)>=16384:
            raise ValueError("Label manifest too large")
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        if report["guest_transport"]["kernel_sha256"]!=kpin:
            raise ValueError("Transport kernel identity differs")
        pid1=inputs/"policy-pid1-sm-disk"
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",raw,{"galwear-sm-labels.list":manifest})
        with tempfile.TemporaryDirectory(prefix="wear51-sm-disk-policy-",dir=root) as tmp:
            work=Path(tmp)
            cpio,log=work/"initramfs.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,kernel_sha256=kpin,policy_sha256=sha(raw),
                          init_sha256=init_sha,label_manifest_sha256=sha(manifest),guest_launch_attempted=True)
            try:
                live=observe_boot(command(kernel,cpio,[{"name":"sm_payload","path":image,"bytes":SIZE}]),log)
                data=log.read_bytes()
                markers=inspect_init_transition(data)
                markers.update(inspect_sm_prerequisites(data))
                markers.update(inspect_ueventd_creation(data,dev_root_label=True))
                markers.update(inspect_dev_root_label(data))
                result.update(live,**markers,policy_loaded=True,enforcing_verified=True)
                if not all(markers[k] for k in ("selinux_status_page_verified","init_binder_version_verified",
                    "ueventd_diagnostic_creation_verified","dev_root_label_verified")):
                    raise ValueError("Combined Binder prerequisites failed")
                labels_result=inspect_disk_labels(data,labels)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-12000:].decode("utf-8","replace")
                verify_image(image,pin)
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or verified_blob(inventory,root)!=raw or verified_transition_contexts(inventory,root)!=contexts:
                raise ValueError("Combined policy inputs changed")
            result.update(labels_result,status="VIRT_WEAR51_ORIGINAL_SM_EXT4_ENFORCING_LABELS_ONLY")
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
