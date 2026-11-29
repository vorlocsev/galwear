#!/usr/bin/env python3
"""Original donor policy load in disposable generic QEMU, never on a host/device."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from r800_extract_ext4 import snapshot_image
from r800_framework_inventory import ext4_member
from r800_donor_preflight import digest
from r800_android_sepolicy_audit import header, MAX_POLICY
from r800_wear51_selinux_intake import original_member
from r800_qemu_android_stock_policy import archive_for, inspect_console
from r800_qemu_guest_abi import verify_baseline
from r800_qemu_property_kernel import verify_config
from r800_qemu_rootfs_preflight import command, verify_archive
from r800_qemu_system_init import observe_boot, kernel_bytes

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def stage_original(image,pin,record,root):
    part=re.sub(r"_[ab]$","",record["partition"])
    if part!="vendor":
        return
    if pin!=record["image_sha256"]:
        raise ValueError("Original vendor pin mismatch")
    path,m=original_member({record["partition"]:record},"vendor","precompiled_sepolicy")
    tool=shutil.which("debugfs")
    if not tool:
        raise ValueError("debugfs unavailable")
    with tempfile.TemporaryDirectory(prefix="wear51-binary-read-",dir=root) as tmp:
        work=Path(tmp)
        private=work/"partition.img"
        snapshot_image(image,private,pin)
        raw=ext4_member(tool,private,path,MAX_POLICY,work)
        if raw is None or len(raw)!=m["bytes"] or sha(raw)!=m["sha256"] or header(raw)["policy_version"]!=30:
            raise ValueError("Original policy identity mismatch")
        if digest(private,4*1024**3)["sha256"]!=pin or digest(image,4*1024**3)["sha256"]!=pin:
            raise ValueError("Vendor changed")
        with (root/"original-policy").open("xb") as out:
            out.write(raw)

def verified_blob(inventory,root):
    binding=inventory["precompiled_binding"]
    if (binding.get("status")!="ORIGINAL_PRECOMPILED_PARTITION_IDS_MATCH_ONLY"
            or binding.get("partition_ids_matched") is not True
            or set(binding["partition_ids"])!={"system","system_ext","product"}
            or not all(v.get("matched") is True for v in binding["partition_ids"].values())
            or inventory.get("incomplete_policy_partitions")
            or inventory.get("safe_to_flash") is not False):
        raise ValueError("Bound original policy required")
    path=root/"original-policy"
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=MAX_POLICY:
        raise ValueError("Missing or invalid staged original policy")
    raw=path.read_bytes()
    if sha(raw)!=binding["original_policy"]["sha256"] or header(raw)["policy_version"]!=30:
        raise ValueError("Staged original policy changed")
    return raw

def experiment(inventory,root,inputs):
    result={"status":"REVIEW_REQUIRED","source_sha":inventory["source_sha"],
            "factory_sha256":inventory["factory_sha256"],"policy_loaded":False,
            "enforcing_verified":False,"android_init_started":False,
            "service_manager_started":False,"device_contacted":False,
            "exynos9110_emulated":False,"safe_to_flash":False}
    try:
        raw=verified_blob(inventory,root)
        kernel=inputs/"policy-kernel/arch/arm64/boot/Image"
        pin=verify_baseline(inputs/"policy-baseline.json",kernel)
        cfg=verify_config(inputs/"policy-kernel/virt-config-evidence.json",pin)
        archive,init_sha=archive_for(inputs/"policy-pid1/init",
                                    inputs/"policy-pid1/initramfs-evidence.json",raw)
        with tempfile.TemporaryDirectory(prefix="wear51-policy-boot-",dir=root) as tmp:
            work=Path(tmp)
            image=work/"Image"
            cpio=work/"policy.cpio"
            image.write_bytes(kernel_bytes(kernel))
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            if sha(kernel_bytes(image))!=pin:
                raise ValueError("Guest kernel changed")
            log=work/"console.log"
            result.update(policy_sha256=sha(raw),generic_kernel_sha256=pin,
                          config_sha256=cfg["config_sha256"],init_sha256=init_sha,
                          archive_sha256=sha(archive),guest_launch_attempted=True)
            try:
                observed=observe_boot(command(image,cpio),log)
                markers=inspect_console(log.read_bytes())
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-8192:].decode("utf-8","replace")
            verify_archive(cpio,archive)
            if sha(kernel_bytes(image))!=pin or verified_blob(inventory,root)!=raw:
                raise ValueError("Guest inputs changed")
            result.update(observed,**markers,status="VIRT_WEAR51_ORIGINAL_POLICY_LOAD_ONLY",
                          policy_loaded=True,enforcing_verified=True)
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
