#!/usr/bin/env python3
"""Check effective QEMU virt-only config, never approve hardware flashing."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from r800_storage_isolation import parse
from r800_initramfs_spec import validate_init

REQUIRED = ("STAGING", "ASHMEM", "SHMEM", "TMPFS", "MEMFD_CREATE", "DEVTMPFS", "ANDROID", "ANDROID_BINDER_IPC", "FUTEX", "POSIX_TIMERS", "MULTIUSER", "ADVISE_SYSCALLS", "SMP", "MMU", "ARM64", "ARM64_4K_PAGES", "ARM_AMBA", "ARM_GIC_V3",
            "ARM_ARCH_TIMER", "ARM_PSCI_FW", "ARCH_VEXPRESS", "PRINTK",
            "TTY", "SERIAL_AMBA_PL011", "SERIAL_AMBA_PL011_CONSOLE",
            "BINFMT_ELF", "BLK_DEV_INITRD", "INITRAMFS_COMPRESSION_NONE")
FORBIDDEN = ("ARCH_EXYNOS", "ARCH_EXYNOS9", "MMC", "SCSI", "MTD", "USB",
             "NET", "MODULES", "PSTORE", "INITRAMFS_FORCE", "ANDROID_BINDERFS", "ANDROID_VSOC", "CMDLINE_FORCE", "CMDLINE_EXTEND")


PROPERTY_REQUIRED = ("NET", "UNIX", "INET", "EPOLL", "EVENTFD", "SIGNALFD", "TIMERFD", "AUDIT", "SECURITY", "SECURITY_NETWORK",
                     "SECURITY_SELINUX", "DEFAULT_SECURITY_SELINUX", "TMPFS_XATTR", "PROC_FS", "SYSFS")
PROPERTY_FORBIDDEN = ("SECURITY_SELINUX_BOOTPARAM", "SECURITY_SELINUX_DISABLE", "SECURITY_SELINUX_DEVELOP",
                      "NETDEVICES", "IPV6", "PACKET", "NETFILTER", "WIRELESS", "BT", "VSOCKETS", "NET_9P", "CAN", "NFC")


BLOCK_REQUIRED = ("BLOCK", "BLK_DEV", "VIRTIO_MENU", "VIRTIO", "VIRTIO_MMIO", "VIRTIO_BLK",
                  "EXT4_FS", "EXT4_FS_SECURITY")
BLOCK_FORBIDDEN = ("PCI", "VIRTIO_PCI", "VIRTIO_BLK_SCSI", "VIRTIO_NET", "BLK_DEV_LOOP",
                   "BLK_DEV_RAM", "BLK_DEV_MD", "BLK_DEV_DM", "ATA", "NVME_CORE",
                   "VIRTIO_MMIO_CMDLINE_DEVICES")
NO_BLOCK_TRANSPORT = ("VIRTIO_BLK", "VIRTIO_MMIO", "EXT4_FS")

CGROUP_REQUIRED = ("CGROUPS", "CGROUP_SCHED", "FAIR_GROUP_SCHED", "CGROUP_CPUACCT",
                   "CPUSETS", "MEMCG", "BLK_CGROUP", "CGROUP_FREEZER")
SYSCTL_REQUIRED = ("PROC_SYSCTL", "SYSCTL")
PERF_REQUIRED = ("HAVE_PERF_EVENTS", "PERF_EVENTS")


def inspect(text: str, source: str, profile: str = "minimal") -> dict:
    if profile not in ("minimal", "property", "block", "compat", "compat-policy", "compat-policy-block", "compat-policy-block-loop", "compat-policy-block-loop-dm", "compat-policy-block-cgroups", "compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf"):
        raise ValueError("Unknown virt profile")
    property_profile = profile in ("property", "block", "compat-policy", "compat-policy-block", "compat-policy-block-loop", "compat-policy-block-loop-dm", "compat-policy-block-cgroups", "compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf")
    block_profile = profile in ("block", "compat-policy-block", "compat-policy-block-loop", "compat-policy-block-loop-dm", "compat-policy-block-cgroups", "compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf")
    required = REQUIRED + (PROPERTY_REQUIRED if property_profile else ())
    if profile == "compat":
        required += ("COMPAT", "EVENTFD", "EPOLL")
    if profile in ("compat-policy", "compat-policy-block", "compat-policy-block-loop", "compat-policy-block-loop-dm", "compat-policy-block-cgroups", "compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf"):
        required += ("COMPAT",)
    if block_profile:
        required += BLOCK_REQUIRED
    forbidden = (tuple(key for key in FORBIDDEN if key != "NET") + PROPERTY_FORBIDDEN
                 if property_profile else FORBIDDEN + ("SECURITY_SELINUX",))
    forbidden += BLOCK_FORBIDDEN if block_profile else NO_BLOCK_TRANSPORT
    if profile in ("compat-policy-block-loop", "compat-policy-block-loop-dm"):
        required += ("BLK_DEV_LOOP",)
        forbidden = tuple(key for key in forbidden if key != "BLK_DEV_LOOP")
    if profile == "compat-policy-block-loop-dm":
        required += ("MD", "BLK_DEV_DM")
        forbidden = tuple(key for key in forbidden if key != "BLK_DEV_DM")
        forbidden += ("DM_VERITY", "DM_CRYPT", "DM_SNAPSHOT", "DM_THIN_PROVISIONING")
    if profile in ("compat-policy-block-cgroups", "compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf"):
        required += CGROUP_REQUIRED
    else:
        forbidden += ("CGROUPS",)
    if profile in ("compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf"):
        required += SYSCTL_REQUIRED
    elif profile == "compat-policy-block-cgroups":
        forbidden += ("PROC_SYSCTL",)
    if profile == "compat-policy-block-cgroups-sysctl-perf":
        required += PERF_REQUIRED
        forbidden += ("ARM_PMU", "HW_PERF_EVENTS", "CGROUP_PERF")
    elif profile == "compat-policy-block-cgroups-sysctl":
        forbidden += ("PERF_EVENTS",)
    config = parse(text)
    for key in required:
        if config.get("CONFIG_" + key) != "y":
            raise ValueError("Missing virt built-in CONFIG_" + key)
    for key in forbidden:
        if config.get("CONFIG_" + key, "n") != "n":
            raise ValueError("Unexpected enabled CONFIG_" + key)
    if config.get("CONFIG_ANDROID_BINDER_DEVICES") != '"binder,hwbinder,vndbinder"':
        raise ValueError("Unexpected legacy Binder device list")
    if config.get("CONFIG_NR_CPUS") != "2":
        raise ValueError("Virt config must allow exactly two CPUs")
    if config.get("CONFIG_INITRAMFS_SOURCE") != '"' + source + '"':
        raise ValueError("Embedded list changed")
    if config.get("CONFIG_CMDLINE") != '""':
        raise ValueError("Unexpected built-in command line")
    if property_profile and config.get("CONFIG_DEFAULT_SECURITY") != '"selinux"':
        raise ValueError("Expected SELinux default security module")
    return {"status": "VIRT_CONFIG_STATIC_ONLY", "profile": profile, "required": list(required),
            "disabled": list(forbidden), "selinux_policy_loaded": False, "property_service_started": False, "nr_cpus": 2,
            "config_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "virtio_block_profile": block_profile,
            "loop_profile": profile in ("compat-policy-block-loop", "compat-policy-block-loop-dm"),
            "device_mapper_profile": profile == "compat-policy-block-loop-dm",
            "device_mapper_runtime_verified": False,
            "loop_driver_runtime_verified": False,
            "cgroups_profile": profile in ("compat-policy-block-cgroups", "compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf"),
            "sysctl_profile": profile in ("compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf"),
            "perf_profile": profile == "compat-policy-block-cgroups-sysctl-perf",
            "perf_event_selinux_verified": False,
            "kptr_restrict_runtime_verified": False,
            "cgroup_setup_runtime_verified": False, "cgroup_v2_freezer_verified": False, "property_event_loop_configured": property_profile,
            "arm32_compat_configured": config.get("CONFIG_COMPAT") == "y",
            "eventfd_configured": config.get("CONFIG_EVENTFD") == "y",
            "signalfd_configured": config.get("CONFIG_SIGNALFD") == "y",
            "epoll_configured": config.get("CONFIG_EPOLL") == "y",
            "timerfd_configured": config.get("CONFIG_TIMERFD") == "y",
            "property_event_loop_runtime_tested": False, "r800_hardware_config": False, "safe_to_flash": False}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--list", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--profile", choices=("minimal", "property", "block", "compat", "compat-policy", "compat-policy-block", "compat-policy-block-loop", "compat-policy-block-loop-dm", "compat-policy-block-cgroups", "compat-policy-block-cgroups-sysctl", "compat-policy-block-cgroups-sysctl-perf"), default="minimal")
    a = p.parse_args()
    try:
        if not a.list.is_absolute() or a.list.name != "initramfs.list":
            raise ValueError("Invalid list path")
        elf = validate_init(a.list.parent / "init")
        result = inspect(a.config.read_text(), str(a.list), a.profile)
        result["init_sha256"] = elf["sha256"]
        rc = 0
    except (OSError, ValueError) as exc:
        result = {"status": "REJECT", "reason": str(exc), "safe_to_flash": False}
        rc = 2
    a.report.write_text(json.dumps(result, indent=2) + "\n")
    print(result["status"])
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
