#!/usr/bin/env python3
"""Bounded ARM32 syscall diagnostics for a separate, disposable QEMU kernel.

No guest ptrace, policy change, guest binary patch or hardware build.
"""
import argparse
import errno
import hashlib
import json
from pathlib import Path
import re
import subprocess

BASE="50db73fc799f20a7120a8b5f653b16cc123d856f"
SYSCALL="arch/arm64/kernel/syscall.c"
TABLE="arch/arm64/include/asm/unistd32.h"
LIMIT=4096
PREFIX=b"galwear-sm-syscall: "
CAP=PREFIX+b"capped=4096"
INCLUDES="#include <linux/syscalls.h>\n"
ENTRY="\tlong ret;\n\n\tif (scno < sc_nr) {"
RETURN="\tif (is_compat_task())\n\t\tret = lower_32_bits(ret);"
HOOK=r'''/* GalWear isolated generic-virt instrumentation only. */
static atomic_t galwear_sm_trace_count = ATOMIC_INIT(0);

static int galwear_sm_trace_enter(struct pt_regs *regs, unsigned int scno)
{
	char path[128] = "-";
	int seq, index = -1;
	long n;
	unsigned int i;

	if (!is_compat_task() || strcmp(current->comm, "servicemanager"))
		return 0;
	seq = atomic_inc_return(&galwear_sm_trace_count);
	if (seq > 4096) {
		if (seq == 4097)
			pr_info("galwear-sm-syscall: capped=4096\n");
		return 0;
	}
	/* Only bounded pathname arguments of known AArch32 syscalls;
	 * never inspect arbitrary buffers or change the syscall result. */
	switch (scno) {
	case 5: case 33: case 85: case 106: case 107: case 195: case 196:
		index = 0;
		break;
	case 322: case 327: case 332: case 334: case 397:
		index = 1;
		break;
	}
	if (index >= 0) {
		n = strncpy_from_user(path,
			(const char __user *)(unsigned long)(u32)regs->regs[index],
			sizeof(path) - 1);
		if (n < 0) {
			path[0] = '?';
			path[1] = '\0';
		} else {
			path[min_t(long, n, sizeof(path) - 1)] = '\0';
			for (i = 0; path[i]; i++)
				if ((unsigned char)path[i] < 33 ||
				    (unsigned char)path[i] > 126)
					path[i] = '?';
			if (!path[0])
				path[0] = '-';
		}
	}
	pr_info("galwear-sm-syscall: enter seq=%d pid=%d nr=%u pc=%08x a0=%08x a1=%08x a2=%08x path=%s\n",
		seq, current->pid, scno, (u32)regs->pc, (u32)regs->regs[0],
		(u32)regs->regs[1], (u32)regs->regs[2], path);
	return seq;
}

'''

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def replace_once(text,old,new):
    if text.count(old)!=1:
        raise ValueError("Pinned syscall instrumentation anchor mismatch")
    return text.replace(old,new,1)

def instrument(raw):
    if len(raw)>65536 or b"galwear-sm-syscall:" in raw:
        raise ValueError("Invalid uninstrumented syscall source")
    text=raw.decode("utf-8")
    text=replace_once(text,INCLUDES,INCLUDES+
        "#include <linux/atomic.h>\n#include <linux/sched.h>\n#include <linux/string.h>\n#include <linux/uaccess.h>\n#include <linux/kernel.h>\n")
    text=replace_once(text,"static void invoke_syscall(",HOOK+"static void invoke_syscall(")
    text=replace_once(text,ENTRY,"\tlong ret;\n\tint galwear_seq = galwear_sm_trace_enter(regs, scno);\n\n\tif (scno < sc_nr) {")
    text=replace_once(text,RETURN,
        '\tif (galwear_seq)\n\t\tpr_info("galwear-sm-syscall: exit seq=%d pid=%d ret=%ld\\n",\n'
        '\t\t\tgalwear_seq, current->pid, ret);\n\n'+RETURN)
    return text.encode("utf-8")

def apply(source,report):
    def git(*args):
        return subprocess.check_output(["git","-C",str(source),*args],timeout=30)
    if git("rev-parse","HEAD").decode().strip()!=BASE:
        raise ValueError("Wrong pinned kernel source")
    target=source/SYSCALL
    table=source/TABLE
    if target.is_symlink() or table.is_symlink():
        raise ValueError("Unexpected kernel source symlink")
    raw=target.read_bytes()
    numbers=table.read_bytes()
    if raw!=git("show","HEAD:"+SYSCALL) or numbers!=git("show","HEAD:"+TABLE):
        raise ValueError("Syscall source/table already changed")
    modified=instrument(raw)
    target.write_bytes(modified)
    result={"status":"VIRT_SM_TRACE_SOURCE_ONLY","base_sha":BASE,
            "original_syscall_sha256":sha(raw),"instrumented_syscall_sha256":sha(modified),
            "syscall_table_sha256":sha(numbers),"syscall_limit":LIMIT,
            "arm32_servicemanager_only":True,"safe_to_flash":False}
    with report.open("x") as stream:
        json.dump(result,stream,sort_keys=True)
    return result

def syscall_names(raw):
    if not 0<len(raw)<=65536:
        raise ValueError("Invalid AArch32 syscall table")
    names={}
    for match in re.finditer(rb"^#define __NR_([A-Za-z0-9_]+)\s+([0-9]+)\s*$",raw,re.M):
        name,num=match[1].decode("ascii"),int(match[2])
        if num in names and names[num]!=name:
            raise ValueError("Ambiguous syscall table")
        names[num]=name
    if len(names)<300 or any(names.get(n)!=v for n,v in
            ((5,"open"),(268,"tgkill"),(322,"openat"),(248,"exit_group"))):
        raise ValueError("Unrecognized AArch32 syscall numbering")
    return names

def verify_inputs(inputs,normal_cfg,normal_pin):
    from r800_qemu_guest_abi import read_bounded_json,verify_baseline
    from r800_wear51_sm_disk_transport import verify_config
    out=inputs/"sm-trace-kernel"
    kernel=out/"arch/arm64/boot/Image"
    pin=verify_baseline(inputs/"sm-trace-baseline.json",kernel)
    cfg=read_bounded_json(out/"virt-config-evidence.json")
    verify_config(cfg,pin,trace=True)
    source_report=out/"sm-trace-source.json"
    provenance=read_bounded_json(source_report)
    source=inputs/"sm-trace-source"
    patched=(source/SYSCALL).read_bytes()
    table=(source/TABLE).read_bytes()
    if (pin==normal_pin or cfg.get("config_sha256")!=normal_cfg.get("config_sha256") or
            cfg.get("trace_source_report_sha256")!=sha(source_report.read_bytes()) or
            provenance.get("status")!="VIRT_SM_TRACE_SOURCE_ONLY" or
            provenance.get("base_sha")!=BASE or provenance.get("safe_to_flash") is not False or
            provenance.get("arm32_servicemanager_only") is not True or provenance.get("syscall_limit")!=LIMIT or
            provenance.get("instrumented_syscall_sha256")!=sha(patched) or
            provenance.get("syscall_table_sha256")!=sha(table)):
        raise ValueError("Separate trace kernel provenance mismatch")
    return kernel,pin,provenance,syscall_names(table)

ENTER=re.compile(rb"galwear-sm-syscall: enter seq=([0-9]{1,4}) pid=([0-9]{1,8}) nr=([0-9]{1,10}) pc=([0-9a-f]{8}) a0=([0-9a-f]{8}) a1=([0-9a-f]{8}) a2=([0-9a-f]{8}) path=([!-~]{1,127})")
EXIT=re.compile(rb"galwear-sm-syscall: exit seq=([0-9]{1,4}) pid=([0-9]{1,8}) ret=(-?[0-9]{1,20})")

def inspect(log,names):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    domain=[i for i,l in enumerate(lines) if l.startswith(b"r800-sm-domain: observation mask=")]
    terminal=[i for i,l in enumerate(lines) if l.startswith(b"r800-sm-original: child=")]
    if len(domain)!=1 or len(terminal)!=1 or domain[0]>=terminal[0]:
        raise ValueError("Missing original child observation window")
    end=terminal[0]
    if lines[end].startswith(b"r800-sm-original: child=alive "):
        cleanup=[i for i,l in enumerate(lines) if l==b"r800-sm-original: cleanup=PASS"]
        if len(cleanup)!=1 or cleanup[0]<=end:
            raise ValueError("Missing original child cleanup window")
        end=cleanup[0]
    rows={}
    capped=False
    for i,line in enumerate(lines):
        if not line.startswith(PREFIX):
            continue
        if not domain[0]<i<end:
            raise ValueError("Syscall observation outside original child window")
        if line==CAP:
            if capped:
                raise ValueError("Duplicate trace cap")
            capped=True
            continue
        entry=ENTER.fullmatch(line)
        if entry:
            seq,pid,nr=map(int,entry.groups()[:3])
            if not 1<=seq<=LIMIT or seq in rows or pid<=0:
                raise ValueError("Invalid trace entry")
            path=entry[8].decode("ascii")
            rows[seq]={"seq":seq,"pid":pid,"nr":nr,"name":names.get(nr,"unknown"),
                       "pc":entry[4].decode("ascii"),"args":[x.decode("ascii") for x in entry.groups()[4:7]],
                       "path":path if path!="-" else None,"return":None}
            continue
        exit_row=EXIT.fullmatch(line)
        if exit_row:
            seq,pid,ret=map(int,exit_row.groups())
            row=rows.get(seq)
            if row is None or row["pid"]!=pid or row["return"] is not None or not -(1<<63)<=ret<(1<<63):
                raise ValueError("Unmatched trace return")
            row["return"]=ret
            if -4095<=ret<0:
                row["errno"]=errno.errorcode.get(-ret,"ERRNO_"+str(-ret))
            continue
        raise ValueError("Invalid trace marker")
    if not rows or sorted(rows)!=list(range(1,len(rows)+1)) or (capped and len(rows)!=LIMIT):
        raise ValueError("Incomplete ARM32 syscall sequence")
    ordered=[rows[i] for i in sorted(rows)]
    aborts=[r for r in ordered if
        (r["name"] in ("tgkill","rt_tgsigqueueinfo") and r["args"][2]=="00000006" and int(r["args"][1],16)==r["pid"]) or
        (r["name"] in ("kill","tkill") and r["args"][1]=="00000006" and int(r["args"][0],16)==r["pid"])]
    failures=[r for r in ordered if "errno" in r]
    registrations=[r for r in ordered if r["name"]=="ioctl" and r["args"][1] in ("40046207","4018620d")]
    loops=[r for r in ordered if r["name"] in ("epoll_wait","epoll_pwait") and r["return"] is not None]
    return {"status":"VIRT_ORIGINAL_SM_SYSCALL_TRACE_ONLY",
            "syscall_count":len(ordered),"syscall_return_count":sum(r["return"] is not None for r in ordered),
            "trace_capped":capped,"trace_complete_window":not capped,
            "binder_context_manager_ioctls":registrations[-16:],
            "event_loop_calls_tail":loops[-16:],
            "self_abort_signal_requests":aborts[-8:],"failed_syscalls_count":len(failures),
            "failed_syscalls_tail":failures[-32:],"syscalls_tail":ordered[-64:],
            "syscalls_sha256":sha(json.dumps(ordered,sort_keys=True,separators=(",",":")).encode()),
            "safe_to_flash":False}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(apply(args.source,args.report),sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
