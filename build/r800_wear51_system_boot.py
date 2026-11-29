#!/usr/bin/env python3
"""Run the exact private Wear51 payload on a separate generic COMPAT kernel."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

from r800_qemu_guest_abi import verify_baseline, read_bounded_json
from r800_qemu_system_init import create_archive, kernel_bytes, inspect_platform, FATAL
from r800_initramfs_spec import validate_init
from r800_wear51_java_fixture import MARKER
from r800_qemu_user_init import EXPECTED, HEARTBEAT_PREFIX

RAM_MIB=1536
COMPARISON_RAM_MIB=768
TIMEOUT=180
MAX_LOG=2*1024**2
SETUP=b"r800-wear51-system: guest binder=8 property=readonly setup=PASS"
BEGIN=b"r800-wear51-system: original app_process32 begin"
END=re.compile(rb"r800-wear51-system: child (exit|signal)=([0-9]+)")

def arguments():
    from r800_wear51_art_probe import app_process_arguments
    return app_process_arguments(framework=True,connectivity=True)

def header():
    args=arguments()
    cp="BOOTCLASSPATH="+args[2].split(":",1)[1]
    return ("/* Generated fixed non-Zygote command. */\n"
            "#define GALWEAR_BOOTCLASSPATH "+json.dumps(cp)+"\n"
            "static char *const GALWEAR_ARGV[]={"+",".join(json.dumps(a) for a in args)+",NULL};\n")

def inspect_console(raw):
    lines=raw.replace(b"\r\n",b"\n").splitlines()
    result={"status":"REVIEW_REQUIRED","java_code_executed":False,
            "guest_binder_version_observed":False,"app_process_started":False,
            "child_exit":None,"child_signal":None,"marker_observed":False,
            "zygote_executed":False,"service_manager_started":False,
            "android_boot_tested":False,"safe_to_flash":False}
    start=EXPECTED.rstrip(b"\n")
    if lines.count(start)!=1 or lines.count(SETUP)!=1 or lines.count(BEGIN)!=1:
        return result
    if not lines.index(start)<lines.index(SETUP)<lines.index(BEGIN):
        return result
    result.update(guest_binder_version_observed=True,app_process_started=True)
    endings=[(i,END.fullmatch(line)) for i,line in enumerate(lines) if END.fullmatch(line)]
    if len(endings)!=1:
        return result
    i,m=endings[0]
    if i<=lines.index(BEGIN):
        return result
    result["child_"+m[1].decode()]=int(m[2])
    marker=MARKER.encode()
    result["marker_observed"]=lines.count(marker)==1 and lines.index(BEGIN)<lines.index(marker)<i
    beats=[l for l in lines if l.startswith(HEARTBEAT_PREFIX)]
    healthy=(beats==[HEARTBEAT_PREFIX+b"00000001",HEARTBEAT_PREFIX+b"00000002"] and
             not any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:i]) and
             not any(FATAL.search(l) for l in lines))
    if result["child_exit"]==0 and result["marker_observed"] and healthy:
        result.update(status="VIRT_ORIGINAL_ANDROIDRUNTIME_JAVA_FIXTURE_ONLY",java_code_executed=True)
    return result

def observe(cmd,log):
    with log.open("xb") as stream:
        proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
        deadline=time.monotonic()+TIMEOUT
        reason="deadline"
        try:
            while time.monotonic()<deadline:
                if log.stat().st_size>MAX_LOG:
                    reason="log_limit"
                    break
                data=log.read_bytes()
                if any(FATAL.search(l) for l in data.splitlines()):
                    reason="guest_fatal"
                    break
                if HEARTBEAT_PREFIX+b"00000002" in data:
                    reason="two_heartbeats"
                    break
                if proc.poll() is not None:
                    reason="qemu_exit"
                    break
                time.sleep(.2)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            if log.stat().st_size>MAX_LOG:
                stream.truncate(MAX_LOG)
    return reason,log.read_bytes()

def verify_runtime(result,ram_mib=RAM_MIB):
    """Re-evaluate complete captured console, not merely a stored PASS flag."""
    try:
        if ram_mib not in (RAM_MIB,COMPARISON_RAM_MIB):
            return False
        raw=result["console_tail"].encode("utf-8")
        if (len(raw)!=result["console_bytes"] or len(raw)>MAX_LOG or
                hashlib.sha256(raw).hexdigest()!=result["console_sha256"]):
            return False
        checked=inspect_console(raw)
        return (checked["java_code_executed"] is True
                and all(result.get(k)==v for k,v in checked.items())
                and result["platform"]==inspect_platform(raw,ram_mib=ram_mib)
                and result["ram_mib"]==ram_mib and result["qemu_cpu"]=="cortex-a53"
                and result["stop_reason"]=="two_heartbeats"
                and result["full_system_launched"] is True
                and result["host_binder_used"] is False
                and all(re.fullmatch(r"[0-9a-f]{64}",result[k]) for k in
                        ("kernel_sha256","init_sha256","initrd_sha256")))
    except (ValueError,TypeError,KeyError,AttributeError):
        return False


def experiment(archive,report,scratch,inputs):
    result={"status":"REVIEW_REQUIRED","java_code_executed":False,
            "full_system_launched":False,"android_boot_tested":False,
            "zygote_executed":False,"host_binder_used":False,"safe_to_flash":False}
    try:
        kernel=inputs/"kernel/arch/arm64/boot/Image"
        digest=verify_baseline(inputs/"baseline.json",kernel)
        cfg=read_bounded_json(inputs/"kernel/virt-config-evidence.json")
        if (cfg.get("status")!="VIRT_CONFIG_STATIC_ONLY" or cfg.get("profile")!="compat"
                or cfg.get("arm32_compat_configured") is not True
                or cfg.get("compiled_kernel_sha256")!=digest or cfg.get("safe_to_flash") is not False):
            raise ValueError("Matching COMPAT kernel required")
        init=inputs/"pid1/init"
        elf=validate_init(init)
        spec=read_bounded_json(inputs/"pid1/initramfs-evidence.json")
        if spec.get("init")!=elf or spec.get("status")!="NON_RELEASE_INITRAMFS_SPEC_ONLY":
            raise ValueError("Diagnostic PID1 provenance mismatch")
        if report["arguments"]!=arguments() or (inputs/"pid1/launch.h").read_text()!=header():
            raise ValueError("Unexpected fixed original command")
        raw=archive.read_bytes()
        if len(raw)!=report["archive_bytes"] or hashlib.sha256(raw).hexdigest()!=report["archive_sha256"]:
            raise ValueError("Private payload changed")
        combined=scratch/"wear51-system-initramfs.cpio"
        with combined.open("xb") as out:
            out.write(create_archive(init))
            out.write(bytes((-out.tell())%4))
            out.write(raw)
        combined.chmod(0o400)
        initrd_sha=hashlib.sha256(combined.read_bytes()).hexdigest()
        del raw
        cmd=["qemu-system-aarch64","-machine","virt,gic-version=3,accel=tcg",
             "-cpu","cortex-a53","-smp","2","-m",str(RAM_MIB)+"M",
             "-nodefaults","-no-reboot","-display","none","-monitor","none",
             "-serial","stdio","-nic","none","-kernel",str(kernel.resolve()),
             "-initrd",str(combined.resolve()),"-append","console=ttyAMA0 rdinit=/init ro loglevel=5 panic=-1"]
        # Kernel evidence needs informational console lines, including memory summary.
        cmd[-1]="console=ttyAMA0 rdinit=/init ro loglevel=7 panic=-1"
        version=subprocess.check_output(["qemu-system-aarch64","--version"],text=True,timeout=10).splitlines()[0]
        def boot_case(ram_mib):
            command=list(cmd)
            command[command.index("-m")+1]=str(ram_mib)+"M"
            row={"full_system_launched":True,"kernel_sha256":digest,"init_sha256":elf["sha256"],
                 "initrd_sha256":initrd_sha,"ram_mib":ram_mib,"qemu_cpu":"cortex-a53",
                 "qemu_version":version,"host_binder_used":False}
            reason,console=observe(command,scratch/f"wear51-system-{ram_mib}-console.log")
            row.update(inspect_console(console),stop_reason=reason,
                       console_bytes=len(console),console_sha256=hashlib.sha256(console).hexdigest(),
                       console_tail=console[-24000:].decode("utf-8","replace"))
            try:
                row["platform"]=inspect_platform(console,ram_mib=ram_mib)
            except ValueError as exc:
                row["platform_review"]=str(exc)
            row["binder_ioctl_errors"]=[l.decode("utf-8","replace") for l in console.splitlines()
                                        if re.search(rb"binder: .*ioctl .*returned -[0-9]+",l)][:32]
            if (not verify_runtime(row,ram_mib) or hashlib.sha256(kernel_bytes(kernel)).hexdigest()!=digest
                    or hashlib.sha256(combined.read_bytes()).hexdigest()!=initrd_sha
                    or validate_init(init)!=elf):
                row.update(status="REVIEW_REQUIRED",java_code_executed=False)
            return row
        result.update(boot_case(RAM_MIB))
        if result["java_code_executed"]:
            # An independent boot; only the RAM allocation changes.
            # Failure never converts this exploratory comparison into baseline failure.
            try:
                result["memory_comparison"]=boot_case(COMPARISON_RAM_MIB)
            except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
                result["memory_comparison"]={"status":"REVIEW_REQUIRED","java_code_executed":False,
                                            "ram_mib":COMPARISON_RAM_MIB,"reason":str(exc)}
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        result.update(status="REVIEW_REQUIRED",java_code_executed=False,reason=str(exc))
    return result

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--header",type=Path,required=True)
    a=p.parse_args()
    with a.header.open("x") as f:
        f.write(header())
