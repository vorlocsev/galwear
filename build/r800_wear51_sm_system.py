#!/usr/bin/env python3
"""Independent original ServiceManager attempt without an Android policy.

No fake manager, no host Binder, no policy bypass on physical hardware.
Results describe only this intentionally incomplete generic COMPAT VM.
"""
import hashlib
from pathlib import Path
import re
import struct
import subprocess
from r800_wear51_system_payload import write_newc, verify_newc, archive_entries
from r800_wear51_system_boot import observe
from r800_qemu_system_init import create_archive, kernel_bytes, inspect_platform, FATAL
from r800_initramfs_spec import validate_init
from r800_qemu_guest_abi import verify_baseline, read_bounded_json
from r800_qemu_user_init import EXPECTED, HEARTBEAT_PREFIX
from r800_framework_inventory import ext4_member

SETUP=b"r800-sm: guest binder=ready selinux-policy=not-loaded"
CONTROL=b"r800-sm: prelaunch ping=1"
EVENT_LOOP=b"r800-sm: eventfd epoll roundtrip=PASS"
KMSG=b"galwear-sm-kmsg: uid=1000 write=PASS"
BEGIN=b"r800-sm: original servicemanager begin uid=1000 gid=1000"
ALIVE=b"r800-sm: child alive at observation"
STOP=b"r800-sm: child stopped by diagnostic"
DONE=b"r800-sm: observation complete"
PING=re.compile(rb"r800-sm: postlaunch ping=([0-3])")
EXIT=re.compile(rb"r800-sm: child (exit|signal)=([0-9]+)")
RAM=768
MAX_BYTES=128*1024**2
SERVICE="/system/bin/servicemanager"
CONFIG="/linkerconfig/ld.config.txt"
CONTEXTS="/system/etc/selinux/plat_service_contexts"
LINKER="/apex/com.android.runtime/bin/linker"
MODE=b"r800-sm: launch mode=explicit-apex-linker"
ENOENT=b"r800-sm: exec: No such file or directory"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def elf_interpreter(raw):
    """Read exactly one bounded PT_INTERP from the original ARM32 PIE."""
    if len(raw)<52 or raw[:7]!=b"\x7fELF\x01\x01\x01" or struct.unpack_from("<HH",raw,16)!=(3,40):
        raise ValueError("Expected ARM32 PIE")
    off=struct.unpack_from("<I",raw,28)[0]
    size,count=struct.unpack_from("<HH",raw,42)
    if size!=32 or not 1<=count<=128 or off<52 or off+size*count>len(raw):
        raise ValueError("Invalid program header table")
    paths=[]
    for i in range(count):
        kind,start,_,_,length,*_=struct.unpack_from("<8I",raw,off+i*size)
        if kind!=3:
            continue
        if not 2<=length<=256 or start+length>len(raw):
            raise ValueError("Invalid PT_INTERP bounds")
        value=raw[start:start+length]
        if value[-1:]!=b"\0" or b"\0" in value[:-1]:
            raise ValueError("Invalid PT_INTERP termination")
        path=value[:-1].decode("ascii")
        if not re.fullmatch(r"/(?:[A-Za-z0-9_+-][A-Za-z0-9_.+-]*/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*",path):
            raise ValueError("Invalid absolute PT_INTERP path")
        paths.append(path)
    if len(paths)!=1:
        raise ValueError("Expected one PT_INTERP")
    return paths[0]


def bootstrap_payload(system,inventory,interp):
    """Only add a complete verified set. Never alias missing original bytes."""
    from r800_wear51_service_manager import BOOTSTRAP_LINKER, BOOTSTRAP_LIBS
    if interp!=BOOTSTRAP_LINKER or inventory.get("pt_interp")!=interp:
        raise ValueError("Unexpected original bootstrap interpreter")
    if inventory.get("complete_original_bootstrap_set") is not True:
        raise ValueError("Original bootstrap set incomplete")
    if set(inventory["library_members"])!=set(BOOTSTRAP_LIBS):
        raise ValueError("Unexpected bootstrap library set")
    tool,image,work=system
    evidence={interp:inventory["elf"]}
    for path in BOOTSTRAP_LIBS:
        record=inventory["library_members"][path]
        if record["status"]!="ORIGINAL_BOOTSTRAP_LIBRARY_STATIC_ONLY":
            raise ValueError("Unverified original bootstrap library")
        evidence[path]=record["elf"]
    rows={}
    total=0
    for path,elf in evidence.items():
        raw=ext4_member(tool,image,path,32*1024**2,work)
        if raw is None or len(raw)!=elf["bytes"] or sha(raw)!=elf["sha256"]:
            raise ValueError("Original bootstrap bytes changed: "+path)
        total+=len(raw)
        if total>32*1024**2:
            raise ValueError("Bootstrap payload exceeds budget")
        rows[path]=(raw,elf["sha256"],0o555 if path==interp else 0o444)
    return rows


def needs_explicit_linker(result,raw):
    return (result.get("status")=="REVIEW_REQUIRED" and result.get("negative_control_passed") is True
            and result.get("original_process_attempted") is True
            and result.get("child_outcome")==[("exit",127)]
            and result.get("stop_reason")=="two_heartbeats"
            and raw.replace(b"\r\n",b"\n").splitlines().count(ENOENT)==1)


def inspect_console(raw,*,explicit=False):
    lines=raw.replace(b"\r\n",b"\n").splitlines()
    result={"status":"REVIEW_REQUIRED","negative_control_passed":False,
            "original_process_attempted":False,"context_manager_registered":False,
            "guest_kmsg_write_verified":False,
            "binder_ping_verified":False,"service_manager_started":False,
            "service_lookup_verified":False,"selinux_policy_loaded":False,
            "production_policy_verified":False,"android_boot_tested":False,
            "safe_to_flash":False}
    start=EXPECTED.rstrip(b"\n")
    if lines.count(KMSG)==1 and lines.count(SETUP)==1 and lines.count(EVENT_LOOP)==1:
        result["guest_kmsg_write_verified"]=lines.index(SETUP)<lines.index(KMSG)<lines.index(EVENT_LOOP)
    if not result["guest_kmsg_write_verified"] or any(lines.count(x)!=1 for x in (start,SETUP,EVENT_LOOP,CONTROL,BEGIN)):
        return result
    if not lines.index(start)<lines.index(SETUP)<lines.index(EVENT_LOOP)<lines.index(CONTROL)<lines.index(BEGIN):
        return result
    if (lines.count(MODE)!=(1 if explicit else 0) or
            (explicit and not lines.index(CONTROL)<lines.index(MODE)<lines.index(BEGIN))):
        return result
    result.update(negative_control_passed=True,event_loop_roundtrip_verified=True,original_process_attempted=True,
                  launch_mode="explicit-apex-linker" if explicit else "kernel-pt-interp")
    if lines.count(DONE)!=1 or lines.index(DONE)<=lines.index(BEGIN):
        return result
    a,b=lines.index(BEGIN),lines.index(DONE)
    middle=lines[a+1:b]
    pings=[int(m[1]) for x in middle if (m:=PING.fullmatch(x))]
    exits=[(m[1].decode(),int(m[2])) for x in middle if (m:=EXIT.fullmatch(x))]
    result["ping_outcomes"]=pings
    result["child_outcome"]=exits
    # Retain exact original Android log text only from the observed guest.
    result["service_log_lines"]=[l.decode("utf-8","replace") for l in middle
        if b"servicemanager" in l.lower() and not l.startswith(b"r800-sm:")][:64]
    result["alive_at_observation"]=middle.count(ALIVE)==1
    healthy=([l for l in lines if l.startswith(HEARTBEAT_PREFIX)]==
             [HEARTBEAT_PREFIX+b"00000001",HEARTBEAT_PREFIX+b"00000002"]
             and not any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:b])
             and not any(FATAL.search(l) for l in lines))
    if healthy and 1<=len(pings)<=5 and pings[-1]==0 and 0 not in pings[:-1] and not exits and middle[-2:]==[ALIVE,STOP]:
        result.update(status="VIRT_ORIGINAL_SM_BINDER_PING_WITHOUT_POLICY_ONLY",
                      context_manager_registered=True,binder_ping_verified=True,
                      service_manager_started=True)
    return result

def experiment(guest,scratch,link,closure,inputs,system,*,sources=None):
    result={"status":"REVIEW_REQUIRED","full_system_launched":False,
            "service_manager_started":False,"context_manager_registered":False,
            "service_lookup_verified":False,"selinux_policy_loaded":False,
            "android_boot_tested":False,"host_binder_used":False,"safe_to_flash":False}
    try:
        if link["status"]!="ORIGINAL_SERVICE_MANAGER_LINKER_LIST_ONLY":
            raise ValueError("Verified ServiceManager linker list required")
        kernel=inputs/"kernel/arch/arm64/boot/Image"
        digest=verify_baseline(inputs/"baseline.json",kernel)
        cfg=read_bounded_json(inputs/"kernel/virt-config-evidence.json")
        if (cfg.get("profile")!="compat" or cfg.get("arm32_compat_configured") is not True
                or cfg.get("eventfd_configured") is not True or cfg.get("epoll_configured") is not True
                or cfg.get("compiled_kernel_sha256")!=digest or cfg.get("safe_to_flash") is not False):
            raise ValueError("Matching isolated COMPAT kernel required")
        init=inputs/"sm-pid1/init"
        elf=validate_init(init)
        spec=read_bounded_json(inputs/"sm-pid1/initramfs-evidence.json")
        if spec.get("status")!="NON_RELEASE_INITRAMFS_SPEC_ONLY" or spec.get("init")!=elf:
            raise ValueError("ServiceManager PID1 provenance mismatch")
        members,payload={},{}
        total=0
        def add(path,raw,digest,mode):
            nonlocal total
            if path in members or not raw or len(raw)>MAX_BYTES-total or sha(raw)!=digest:
                raise ValueError("ServiceManager archive member mismatch: "+path)
            members[path]={"mode":mode,"bytes":len(raw),"sha256":digest}
            payload[path]=raw
            total+=len(raw)
        for path,digest0 in sorted(link["staged_sha256"].items()):
            file=guest/path.lstrip("/")
            if file.is_symlink() or not file.is_file() or file.resolve()!=guest.resolve()/path.lstrip("/"):
                raise ValueError("Unexpected ServiceManager staged path")
            if file.stat().st_size>MAX_BYTES-total:
                raise ValueError("ServiceManager archive budget exceeded")
            add(path,file.read_bytes(),digest0,0o555 if path in
                (SERVICE,"/apex/com.android.runtime/bin/linker") else 0o444)
        add(CONFIG,(guest/CONFIG.lstrip("/")).read_bytes(),link["config_sha256"],0o444)
        tool,image,work=system
        ctx=closure["configs"][CONTEXTS]
        if ctx["status"]!="ORIGINAL_METADATA_ONLY":
            raise ValueError("Original service contexts unavailable")
        raw=ext4_member(tool,image,CONTEXTS,16*1024**2,work)
        add(CONTEXTS,raw,ctx["sha256"],0o444)
        if SERVICE not in members or members[SERVICE]["sha256"]!=closure["root_elf"]["sha256"]:
            raise ValueError("Original executable identity mismatch")
        interp=elf_interpreter(payload[SERVICE])
        result["original_pt_interp"]=interp
        # Direct kernel exec now uses the exact original interpreter when its
        # complete early-init Bionic set is available. If not, retain the
        # previous negative direct-exec and independent APEX comparison.
        result["bootstrap_members"]={}
        try:
            rows=bootstrap_payload(system,closure.get("bootstrap_inventory",{}),interp)
            if set(rows)&set(members) or sum(len(v[0]) for v in rows.values())>MAX_BYTES-total:
                raise ValueError("Bootstrap payload overlaps or exceeds budget")
            for path,(raw,pin,mode) in sorted(rows.items()):
                add(path,raw,pin,mode)
            result["bootstrap_members"]={p:members[p] for p in sorted(rows)}
        except (OSError,ValueError,TypeError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
            result["bootstrap_review"]=str(exc)
        result["pt_interp_staged"]=interp in members or interp=="/system/bin/linker"
        result["pt_interp_is_runtime_linker"]=interp==LINKER
        from r800_wear51_sm_labeled_image import prepare as prepare_labeled_image
        platform_path="/system/etc/selinux/plat_file_contexts"
        try:
            platform=closure["configs"][platform_path]
            platform_raw=ext4_member(tool,image,platform_path,4*1024**2,work)
            if (platform["status"]!="ORIGINAL_METADATA_ONLY" or platform_raw is None or
                    len(platform_raw)!=platform["bytes"] or sha(platform_raw)!=platform["sha256"]):
                raise ValueError("Original platform file contexts unavailable")
            result["labeled_ext4_intake"]=prepare_labeled_image(
                members,payload,platform_raw,platform["sha256"],scratch,sources=sources,guest_inputs=inputs)
        except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
            result["labeled_ext4_intake"]={"status":"REVIEW_REQUIRED","reason":str(exc),
                                           "safe_to_flash":False}
        rows=archive_entries(members,payload)
        archive=scratch/"sm-private-payload.cpio"
        write_newc(archive,rows)
        payload_sha=verify_newc(archive,rows)
        combined=scratch/"sm-private-initramfs.cpio"
        with combined.open("xb") as out:
            out.write(create_archive(init))
            out.write(bytes((-out.tell())%4))
            out.write(archive.read_bytes())
        combined.chmod(0o400)
        initrd_sha=sha(combined.read_bytes())
        cmd=["qemu-system-aarch64","-machine","virt,gic-version=3,accel=tcg",
             "-cpu","cortex-a53","-smp","2","-m",str(RAM)+"M",
             "-nodefaults","-no-reboot","-display","none","-monitor","none",
             "-serial","stdio","-nic","none","-kernel",str(kernel.resolve()),
             "-initrd",str(combined.resolve()),"-append",
             "console=ttyAMA0 rdinit=/init ro loglevel=7 panic=-1"]
        result.update(full_system_launched=True,kernel_sha256=digest,init_sha256=elf["sha256"],
                      payload_sha256=payload_sha,initrd_sha256=initrd_sha,member_count=len(members),
                      servicemanager_sha256=members[SERVICE]["sha256"],ram_mib=RAM,
                      original_service_contexts_sha256=ctx["sha256"],
                      no_property_service=True,no_android_policy=True)
        reason,console=observe(cmd,scratch/"sm-system-console.log")
        result.update(inspect_console(console),stop_reason=reason,console_sha256=sha(console),
                      console_bytes=len(console),console_tail=console[-24000:].decode("utf-8","replace"))
        try:
            result["platform"]=inspect_platform(console,ram_mib=RAM)
        except ValueError as exc:
            result["platform_review"]=str(exc)
        if (reason!="two_heartbeats" or "platform" not in result or
                sha(kernel_bytes(kernel))!=digest or sha(combined.read_bytes())!=initrd_sha or
                validate_init(init)!=elf):
            result.update(status="REVIEW_REQUIRED",service_manager_started=False,
                          context_manager_registered=False,binder_ping_verified=False)
        elif result["pt_interp_staged"] or needs_explicit_linker(result,console):
            # Preserve the direct-exec outcome. A fresh VM changes only the
            # entrypoint, selecting the exact APEX linker that passed --list.
            compare={k:result[k] for k in ("kernel_sha256","init_sha256","initrd_sha256",
                    "servicemanager_sha256","payload_sha256","ram_mib","host_binder_used",
                    "no_android_policy","no_property_service","original_pt_interp","pt_interp_staged","bootstrap_members")}
            command=list(cmd)
            command[-1]+=" galwear.sm_explicit_linker=1"
            reason2,raw2=observe(command,scratch/"sm-explicit-linker-console.log")
            compare.update(inspect_console(raw2,explicit=True),stop_reason=reason2,
                           console_sha256=sha(raw2),console_bytes=len(raw2),
                           console_tail=raw2[-24000:].decode("utf-8","replace"),
                           explicit_linker_sha256=members[LINKER]["sha256"])
            try:
                compare["platform"]=inspect_platform(raw2,ram_mib=RAM)
            except ValueError as exc:
                compare["platform_review"]=str(exc)
            if (reason2!="two_heartbeats" or "platform" not in compare or
                    sha(kernel_bytes(kernel))!=digest or sha(combined.read_bytes())!=initrd_sha or
                    validate_init(init)!=elf):
                compare.update(status="REVIEW_REQUIRED",service_manager_started=False,
                               context_manager_registered=False,binder_ping_verified=False)
            result["explicit_linker_comparison"]=compare
    except (OSError,ValueError,TypeError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        result.update(status="REVIEW_REQUIRED",reason=str(exc),service_manager_started=False,
                      context_manager_registered=False,binder_ping_verified=False)
    return result
