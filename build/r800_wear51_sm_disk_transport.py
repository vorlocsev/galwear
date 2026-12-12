#!/usr/bin/env python3
"""Read-only, noexec QEMU transport for private original Wear51 payload.

No policy loaded, no donor executable launched, no host devices or mounts.
"""
from pathlib import Path
import tempfile
import subprocess
import re

from r800_qemu_readonly_disks import command, disk_archive, inspect_console as inspect_disks
from r800_qemu_guest_abi import verify_baseline, read_bounded_json
from r800_qemu_system_init import kernel_bytes, observe_boot
from r800_qemu_rootfs_preflight import verify_archive
from r800_initramfs_spec import validate_init
from r800_wear51_sm_labeled_image import stream_sha256, sha
from r800_qemu_virt_contract import BLOCK_REQUIRED,BLOCK_FORBIDDEN,PROPERTY_REQUIRED,PROPERTY_FORBIDDEN,REQUIRED,FORBIDDEN
from r800_qemu_user_init import HEARTBEAT_PREFIX

SIZE=192*1024**2
PREFIX=b"r800-sm-disk:"
MARKERS=(b"r800-sm-disk: arm32=PASS servicemanager bootstrap-linker bionic-libc",
         b"r800-sm-disk: PASS transport-only noexec policy=not-loaded")

def inspect_console(log,disks):
    result=inspect_disks(log,disks)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(PREFIX)]
    if markers!=list(MARKERS):
        raise ValueError("Missing or unexpected original payload transport markers")
    disk_end=b"r800-virt-disk: PASS count=1 policy=not-loaded android=not-started"
    if not lines.index(disk_end)<lines.index(MARKERS[0])<lines.index(MARKERS[1]):
        raise ValueError("Unexpected original payload transport marker order")
    if any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(MARKERS[1])]):
        raise ValueError("Heartbeat before original payload checks")
    return {**result,"guest_arm32_elf_headers_verified":True,"mount_noexec_verified":True,
            "original_executable_launched":False,"service_manager_started":False,
            "guest_selinux_labels_verified":False,"safe_to_flash":False}

def verify_image(image,pin):
    if (not re.fullmatch(r"[a-f0-9]{64}",pin) or image.is_symlink() or
            not image.is_file() or image.resolve()!=image.absolute() or image.stat().st_size!=SIZE):
        raise ValueError("Invalid private labeled EXT4")
    with image.open("rb") as stream:
        if stream_sha256(stream)!=pin:
            raise ValueError("Private labeled EXT4 identity mismatch")

def verify_config(cfg,pin,*,trace=False,cgroups=False,sysctl=False,perf=False):
    from r800_qemu_virt_contract import CGROUP_REQUIRED,SYSCTL_REQUIRED,PERF_REQUIRED
    if perf and not (sysctl and cgroups):
        raise ValueError("PERF profile requires SYSCTL and Cgroups")
    if sysctl and not cgroups:
        raise ValueError("SYSCTL requires Cgroups")
    if trace and cgroups:
        raise ValueError("Distinct trace and Cgroups profiles required")
    required=set(REQUIRED+BLOCK_REQUIRED+PROPERTY_REQUIRED+("COMPAT",))
    forbidden=set(x for x in FORBIDDEN if x!="NET")|set(BLOCK_FORBIDDEN+PROPERTY_FORBIDDEN)
    if cgroups:
        required.update(CGROUP_REQUIRED)
    if sysctl:
        required.update(SYSCTL_REQUIRED)
    if perf:
        required.update(PERF_REQUIRED)
        forbidden.update(("ARM_PMU","HW_PERF_EVENTS","CGROUP_PERF"))
    profile="compat-policy-block-cgroups-sysctl-perf" if perf else "compat-policy-block-cgroups-sysctl" if sysctl else "compat-policy-block-cgroups" if cgroups else "compat-policy-block"
    if (cfg.get("status")!="VIRT_CONFIG_STATIC_ONLY" or cfg.get("profile")!=profile
            or (perf and cfg.get("perf_profile") is not True)
            or (sysctl and cfg.get("sysctl_profile") is not True)
            or (cgroups and cfg.get("cgroups_profile") is not True)
            or cfg.get("compiled_kernel_sha256")!=pin or cfg.get("safe_to_flash") is not False
            or cfg.get("diagnostic_trace_only",False) is not trace
            or cfg.get("arm32_compat_configured") is not True or cfg.get("virtio_block_profile") is not True
            or not required<=set(cfg.get("required",[])) or not forbidden<=set(cfg.get("disabled",[]))):
        raise ValueError("Matching isolated COMPAT SELinux block kernel required")

def experiment(image,report,inputs,scratch):
    result={"status":"REVIEW_REQUIRED","guest_mounted":False,"guest_selinux_labels_verified":False,
            "original_executable_launched":False,"service_manager_started":False,"safe_to_flash":False}
    try:
        if (report.get("status")!="PRIVATE_SM_ORIGINAL_APEX_PLATFORM_LABELED_EXT4_READBACK_ONLY"
                or report.get("xattr_readback_verified") is not True
                or report.get("original_apex_xattrs_readback_verified") is not True
                or report.get("payload_readback_verified") is not True
                or report.get("image_bytes")!=SIZE or report.get("safe_to_flash") is not False):
            raise ValueError("Verified original labeled image required")
        image=Path(image).resolve(strict=True)
        pin=report["image_sha256"]
        verify_image(image,pin)
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        pid1=inputs/"sm-disk-pid1"
        init=validate_init(pid1/"init")
        spec=read_bounded_json(pid1/"initramfs-evidence.json")
        if spec.get("status")!="NON_RELEASE_INITRAMFS_SPEC_ONLY" or spec.get("init")!=init:
            raise ValueError("Transport PID1 provenance mismatch")
        binary=(pid1/"init").read_bytes()
        if sha(binary)!=init["sha256"] or len(binary)>2*1024**2:
            raise ValueError("Transport PID1 identity mismatch")
        disks=[{"name":"sm_payload","path":image,"bytes":SIZE,"sha256":pin,"manifest_slot":"vda"}]
        archive=disk_archive(binary,disks)
        with tempfile.TemporaryDirectory(prefix="wear51-sm-disk-",dir=scratch) as tmp:
            work=Path(tmp)
            cpio,log=work/"transport.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            image.chmod(0o400)
            result.update(image_sha256=pin,kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          init_sha256=init["sha256"],archive_sha256=sha(archive),guest_launch_attempted=True)
            try:
                live=observe_boot(command(kernel,cpio,disks),log)
                markers=inspect_console(log.read_bytes(),disks)
            finally:
                if log.is_file():
                    with log.open("rb") as stream:
                        stream.seek(max(0,log.stat().st_size-8192))
                        result["console_tail"]=stream.read(8192).decode("utf-8","replace")
                verify_image(image,pin)
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or validate_init(pid1/"init")!=init:
                raise ValueError("Transport inputs changed")
            result.update(live,**markers,status="VIRT_WEAR51_ORIGINAL_SM_EXT4_TRANSPORT_ONLY",guest_mounted=True)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
