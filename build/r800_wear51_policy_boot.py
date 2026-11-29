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
from r800_qemu_system_init import observe_boot, kernel_bytes, classify_console, MAX_LOG
from r800_qemu_user_init import EXPECTED, HEARTBEAT_PREFIX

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

def inspect_kernel_policy_audit(log):
    """Narrow kernel-console observations, not a replacement for live PID1 proof."""
    lines=log.replace(b"\r\n",b"\n").splitlines()
    result={"kernel_policy_load_audit_observed":False,
            "kernel_enforcing_console_denial_observed":False,
            "postload_console_blocked":False}
    startup=EXPECTED.rstrip(b"\n")
    if lines.count(startup)!=1:
        return result
    idx=lines.index(startup)
    if not any(b"Run /init as init process" in line for line in lines[:idx]):
        return result
    classify_console(lines)
    late=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",line) for line in lines[idx+1:]]
    loads=[i for i,line in enumerate(late)
           if re.fullmatch(rb"audit: type=1403 audit\([0-9]+\.[0-9]+:[0-9]+\): .*?\blsm=selinux res=1",line)]
    all_loads=[line for line in late if line.startswith(b"audit: type=1403 ")]
    if len(loads)!=1 or len(all_loads)!=1:
        return result
    result["kernel_policy_load_audit_observed"]=True
    after=late[loads[0]+1:]
    denial=re.compile(rb'^audit: type=1400 audit\([0-9]+\.[0-9]+:[0-9]+\): '
                      rb'avc:\s+denied\s+"?\s*\{\s*"?\s*write\s*"?\s*\}\s*"?\s+for\s+"?\s*'
                      rb'pid=1 comm="init" path="/dev/console" .*'
                      rb'\bscontext=u:r:kernel:s0 tcontext=u:object_r:rootfs:s0 '
                      rb'tclass=chr_file permissive=0$')
    denied=any(denial.fullmatch(line) for line in after)
    result["kernel_enforcing_console_denial_observed"]=denied
    result["postload_console_blocked"]=(denied and
        not any(line.startswith(HEARTBEAT_PREFIX) for line in after))
    return result

CONSOLE_MARKER=b"r800-wear51-console: devtmpfs=ready"

def inspect_devtmpfs_console(log):
    """Require the exact pre-load marker from the separate diagnostic binary."""
    lines=log.replace(b"\r\n",b"\n").splitlines()
    startup=EXPECTED.rstrip(b"\n")
    markers=[i for i,line in enumerate(lines) if line.startswith(b"r800-wear51-console:")]
    if (lines.count(startup)!=1 or len(markers)!=1
            or lines[markers[0]]!=CONSOLE_MARKER or lines.index(startup)>=markers[0]):
        raise ValueError("Missing or invalid devtmpfs console marker")
    if any(line.startswith((b"r800-stock-policy:",HEARTBEAT_PREFIX,b"audit: type=1403 "))
           for line in lines[lines.index(startup)+1:markers[0]]):
        raise ValueError("Devtmpfs console marker after policy activity")
    return {"devtmpfs_console_reopened_reported":True}

def experiment(inventory,root,inputs,*,console_mode="rootfs"):
    result={"status":"REVIEW_REQUIRED","source_sha":inventory["source_sha"],
            "factory_sha256":inventory["factory_sha256"],"policy_loaded":False,
            "enforcing_verified":False,"android_init_started":False,
            "kernel_policy_load_audit_observed":False,
            "kernel_enforcing_console_denial_observed":False,
            "postload_console_blocked":False,
            "service_manager_started":False,"device_contacted":False,
            "exynos9110_emulated":False,"safe_to_flash":False}
    result["console_mode"]=console_mode
    result["devtmpfs_console_reopened_reported"]=False
    try:
        if console_mode not in ("rootfs","devtmpfs"):
            raise ValueError("Unknown console mode")
        raw=verified_blob(inventory,root)
        kernel=inputs/"policy-kernel/arch/arm64/boot/Image"
        pin=verify_baseline(inputs/"policy-baseline.json",kernel)
        cfg=verify_config(inputs/"policy-kernel/virt-config-evidence.json",pin)
        pid1=inputs/("policy-pid1-devtmpfs" if console_mode=="devtmpfs" else "policy-pid1")
        archive,init_sha=archive_for(pid1/"init",pid1/"initramfs-evidence.json",raw)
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
            observation_error=None
            try:
                observed=observe_boot(command(image,cpio),log)
                markers=inspect_console(log.read_bytes())
            except ValueError as exc:
                observation_error=exc
            finally:
                if log.is_file() and log.stat().st_size<=MAX_LOG:
                    result["console_tail"]=log.read_bytes()[-8192:].decode("utf-8","replace")
            verify_archive(cpio,archive)
            if sha(kernel_bytes(image))!=pin or verified_blob(inventory,root)!=raw:
                raise ValueError("Guest inputs changed")
            if observation_error is not None:
                # A stalled output channel is not a successful live boot gate.
                # Preserve narrower kernel evidence only for this known failure.
                if str(observation_error)=="Live heartbeat stalled" and log.is_file() and log.stat().st_size<=MAX_LOG:
                    data=log.read_bytes()
                    result.update(inspect_kernel_policy_audit(data))
                    if console_mode=="devtmpfs":
                        try:
                            result.update(inspect_devtmpfs_console(data))
                        except ValueError:
                            pass
                raise observation_error
            data=log.read_bytes()
            if console_mode=="devtmpfs":
                result.update(inspect_devtmpfs_console(data))
            result.update(inspect_kernel_policy_audit(data))
            result.update(observed,**markers,status="VIRT_WEAR51_ORIGINAL_POLICY_LOAD_ONLY",
                          policy_loaded=True,enforcing_verified=True)
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
