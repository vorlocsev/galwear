#!/usr/bin/env python3
"""Compare original policy and verified donor EXT4, without executing donor files."""
from pathlib import Path
import tempfile
import re
import subprocess
import shutil
import stat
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
from r800_wear51_sm_diagnostic_disk import build as build_diagnostic_disk,verify_disk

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

SERVICE_CONTEXTS="/system/etc/selinux/plat_service_contexts"
CANONICAL=b"r800-sm-canonical: system=PASS same-inode=1 ro=1 nosuid=1 nodev=1 noexec=1"
SM_PREFIX=b"r800-sm-domain: observation mask="
EXEC_LAYOUT=b"r800-sm-exec-layout: PASS system-apex=ro-exec-nodev linkerconfig=ro-noexec donor-view=ro-noexec"
STOCK_FORK=b"r800-sm-original: fork=PASS direct-pt-interp=1"
STOCK_PREFIX=b"r800-sm-original:"

def inspect_disk_labels(log,labels,*,nosuid=True):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    if labels.get(SERVICE_CONTEXTS)!="u:object_r:service_contexts_file:s0" or len(labels)<2:
        raise ValueError("Missing service-context access control")
    end=PREFIX+f" checked={len(labels)-1} denied=1 domain=init enforcing=1".encode()
    if [l for l in lines if l.startswith(PREFIX)]!=[MOUNT,end]:
        raise ValueError("Guest original EXT4 init-access observations incomplete")
    transition=b"r800-wear51-transition: tmpfs-dev=ready"
    complete=b"r800-sm-prereq: observation-complete"
    if not lines.index(MOUNT)<lines.index(transition)<lines.index(complete)<lines.index(end):
        raise ValueError("Unexpected original disk policy sequence")
    pattern=rb"r800-sm-diag-disk: payload=(vd[ab]) diagnostic=(vd[ab]) ro=1 nosuid="+(b"1" if nosuid else b"0")+rb" nodev=1 exec=1"
    disks=[(i,re.fullmatch(pattern,l))
           for i,l in enumerate(lines) if l.startswith(b"r800-sm-diag-disk:")]
    if len(disks)!=1 or not disks[0][1] or disks[0][1][1]==disks[0][1][2] or disks[0][0]>=lines.index(MOUNT):
        raise ValueError("Missing separate diagnostic disk mount evidence")
    if [l for l in lines if l.startswith(b"r800-sm-canonical:")]!=[CANONICAL] or not disks[0][0]<lines.index(CANONICAL)<lines.index(MOUNT):
        raise ValueError("Missing canonical donor subtree bind mount")
    payload_device=disks[0][1][1]
    denial=[i for i,l in enumerate(lines) if l.startswith(b"audit: type=1400 ") and
            b"denied" in l and b"getattr" in l and b"pid=1 " in l and
            b'name="plat_service_contexts"' in l and (b'dev="'+payload_device+b'"') in l and
            b"scontext=u:r:init:s0 tcontext=u:object_r:service_contexts_file:s0 tclass=file permissive=0" in l]
    if len(denial)!=1 or not lines.index(complete)<denial[0]<lines.index(end):
        raise ValueError("Missing exact enforcing init service-context denial")
    sm=[l for l in lines if l.startswith(b"r800-sm-domain:")]
    if len(sm)!=1:
        raise ValueError("Missing diagnostic ServiceManager outcome")
    match=re.fullmatch(rb"r800-sm-domain: observation mask=([0-9]{1,3}) diagnostic-only uid=1000",sm[0])
    mask=int(match[1]) if match else 0
    if match:
        if not 1<=mask<=127 or not mask&1:
            raise ValueError("Invalid diagnostic observation mask")
    elif not re.fullmatch(rb"r800-sm-domain: FAIL exit=(?:51|6[0-4])",sm[0]):
        raise ValueError("Invalid diagnostic ServiceManager domain outcome")
    if lines.index(sm[0])<=lines.index(end) or any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:lines.index(sm[0])]):
        raise ValueError("Unexpected diagnostic domain order")
    nosuid_denials=[i for i,l in enumerate(lines) if l.startswith(b"audit: type=1400 ") and
        b"denied" in l and b"nosuid_transition" in l and
        b"scontext=u:r:init:s0 tcontext=u:r:servicemanager:s0 tclass=process2 permissive=0" in l]
    denied=(len(nosuid_denials)==1 and lines.index(end)<nosuid_denials[0]<lines.index(sm[0])
            and sm[0]==b"r800-sm-domain: FAIL exit=63")
    if nosuid_denials and not (nosuid and denied):
        raise ValueError("Unexpected nosuid transition denial")
    if nosuid and mask:
        raise ValueError("Unexpected transition success in nosuid control")
    label_verified=bool(mask&8 or mask&4)
    read_verified=bool(mask&16 or mask&64)
    passed=(mask&59)==59  # domain + status + canonical label/read + Binder
    return {"guest_selinux_labels_verified":label_verified,
            "guest_label_count":len(labels) if label_verified else len(labels)-1,
            "init_accessible_label_count":len(labels)-1,"init_service_contexts_denial_verified":True,
            "diagnostic_servicemanager_domain_verified":bool(mask&1),
            "diagnostic_sm_selinux_status_verified":bool(mask&2),
            "diagnostic_sm_alternate_label_verified":bool(mask&4),
            "diagnostic_sm_canonical_label_verified":bool(mask&8),
            "diagnostic_sm_canonical_read_verified":bool(mask&16),
            "diagnostic_sm_binder_version_verified":bool(mask&32),
            "diagnostic_sm_alternate_read_verified":bool(mask&64),
            "diagnostic_sm_service_context_read_verified":read_verified,
            "diagnostic_sm_all_canonical_prerequisites_verified":passed,
            "canonical_system_same_inode_verified":True,
            "diagnostic_sm_observation":sm[0].decode("ascii"),
            "diagnostic_disk_mount_verified":True,"diagnostic_disk_nosuid_verified":nosuid,
            "diagnostic_disk_suid_capable_mount_verified":not nosuid,
            "nosuid_transition_denial_verified":denied,
            "mount_noexec_verified":True,"original_executable_launched":False,
            "service_manager_started":False,"context_manager_registered":False}

STOCK_KMSG_OPTION="printk.devkmsg=on"

def original_command(args):
    """Only the disposable original-execution VM requests unthrottled kmsg.
    The existing host timeout and log-size limits remain in force."""
    args=list(args)
    if args.count("-append")!=1:
        raise ValueError("Unexpected guest command line")
    i=args.index("-append")+1
    if i>=len(args) or any(x.startswith("printk.devkmsg=") for x in args[i].split()):
        raise ValueError("Unexpected preexisting devkmsg option")
    args[i]+=" "+STOCK_KMSG_OPTION
    return args

def inspect_original(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    cmdlines=[l for l in lines if l.startswith(b"Kernel command line: ")]
    if len(cmdlines)!=1 or cmdlines[0].split().count(STOCK_KMSG_OPTION.encode())!=1:
        raise ValueError("Missing original guest diagnostic logging option")
    layouts=[l for l in lines if l.startswith(b"r800-sm-exec-layout:")]
    sm=[l for l in lines if l.startswith(SM_PREFIX)]
    events=[l for l in lines if l.startswith(STOCK_PREFIX)]
    if layouts!=[EXEC_LAYOUT] or not lines.index(CANONICAL)<lines.index(EXEC_LAYOUT)<lines.index(MOUNT):
        raise ValueError("Original executable layout not verified")
    if len(sm)!=1 or not events or events[0]!=STOCK_FORK or lines.index(events[0])<=lines.index(sm[0]):
        raise ValueError("Original ServiceManager fork not verified")
    if any(l.startswith(HEARTBEAT_PREFIX) for l in lines[:lines.index(events[-1])]):
        raise ValueError("Heartbeat before original observation")
    alive=(len(events)==3 and events[2]==STOCK_PREFIX+b" cleanup=PASS" and
           re.fullmatch(rb"r800-sm-original: child=alive exe-inode=[01] domain=[01]",events[1]))
    ended=(len(events)==2 and re.fullmatch(rb"r800-sm-original: child=(?:exit|signal) code=[0-9]{1,3}",events[1]))
    if not alive and not ended:
        raise ValueError("Incomplete original child lifecycle")
    exact=bool(alive and events[1]==STOCK_PREFIX+b" child=alive exe-inode=1 domain=1")
    child_exit=None
    if ended:
        match=re.fullmatch(rb"r800-sm-original: child=exit code=([0-9]{1,3})",events[1])
        if match:
            child_exit=int(match[1])
    # Reserved pre-exec exit values are diagnostic hints, not proof: a
    # successfully executed donor program could also return such a value.
    hint={70:"rlimit",71:"execve-other",72:"setgroups",73:"setgid",74:"setuid",
          75:"execve-EACCES",76:"execve-ENOENT",77:"execve-ENOEXEC",78:"execve-EPERM",79:"null-open",85:"null-dup"}.get(child_exit)
    return {"original_exec_attempted":True,"original_exec_layout_verified":True,
            "original_guest_unthrottled_kmsg_requested":True,"original_child_exit_hint":hint,
            "original_executable_launched":exact,"original_servicemanager_domain_verified":exact,
            "original_child_alive_observed":bool(alive),"original_child_observation":events[1].decode("ascii"),
            "service_manager_started":False,"context_manager_registered":False,
            "binder_ping_verified":False,"original_child_cleanup_verified":True}

PING_PREFIX=b"r800-sm-binder-ping:"
PID_PREFIX=b"r800-sm-binder-pid:"

def inspect_binder_ping(log,trace,original,*,shell=False,interface=False,list_services=False,lookup=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[(i,re.fullmatch(rb"r800-sm-binder-ping: (before|during|after)=(0|1|2|3|4|6[0-4])",l))
             for i,l in enumerate(lines) if l.startswith(PING_PREFIX)]
    pidrows=[(i,re.fullmatch(rb"r800-sm-binder-pid: pid=([1-9][0-9]{0,7})",l))
             for i,l in enumerate(lines) if l.startswith(PID_PREFIX)]
    if not markers or any(not m for _,m in markers) or len(pidrows)!=1 or not pidrows[0][1]:
        raise ValueError("Incomplete Binder probe markers")
    pid=int(pidrows[0][1][1])
    terminal=original["original_child_observation"].encode("ascii")
    fork=lines.index(STOCK_FORK)
    end=lines.index(terminal)
    alive=original["original_child_alive_observed"]
    phases=[m[1].decode("ascii") for _,m in markers]
    if phases!=(["before","during","after"] if alive else ["before"]):
        raise ValueError("Invalid Binder probe phases")
    if not markers[0][0]<fork<pidrows[0][0]<end:
        raise ValueError("Invalid Binder prelaunch sequence")
    if alive and not pidrows[0][0]<markers[1][0]<end<lines.index(STOCK_PREFIX+b" cleanup=PASS")<markers[2][0]:
        raise ValueError("Invalid Binder live and cleanup sequence")
    codes={m[1].decode("ascii"):int(m[2]) for _,m in markers}
    registered=[r for r in trace.get("binder_context_manager_ioctls",[]) if
                r.get("pid")==pid and r.get("return")==0]
    loops=[r for r in trace.get("event_loop_calls_tail",[]) if r.get("pid")==pid]
    proof=(alive and trace.get("trace_complete_window") is True and bool(registered) and
           any(r.get("seq",0)>registered[0]["seq"] for r in loops) and
           codes=={"before":1,"during":0,"after":1})
    result={"original_stock_pid":pid,"binder_ping_results":codes,
            "original_context_manager_ioctl_verified":bool(registered),
            "original_event_loop_after_registration_verified":bool(registered) and any(
                r.get("seq",0)>registered[0]["seq"] for r in loops),
            "context_manager_registered":proof,"binder_ping_verified":proof,
            "service_manager_started":proof,
            "property_service_ready_verified":False,
            "shell_interface_descriptor_verified":False,
            "shell_list_services_verified":False,
            "shell_check_service_verified":False}
    if lookup and not list_services:
        raise ValueError("Lookup probe requires list probe")
    if list_services and not interface:
        raise ValueError("List probe requires verified interface probe")
    if interface and not shell:
        raise ValueError("Interface probe requires independent shell client")
    if shell:
        client=[(i,re.fullmatch(rb"r800-sm-shell-ping: (before|during|after)=(0|1|2|3|4|6[0-4])",l))
                for i,l in enumerate(lines) if l.startswith(b"r800-sm-shell-ping:")]
        if len(client)!=len(markers) or any(not m for _,m in client):
            raise ValueError("Incomplete independent shell probe")
        if [m[1] for _,m in client]!=[m[1] for _,m in markers]:
            raise ValueError("Mismatched shell probe phases")
        bounds=[fork,end,len(lines)] if alive else [fork]
        if any(not a[0]<b[0]<bound for a,b,bound in zip(markers,client,bounds)):
            raise ValueError("Invalid independent shell probe ordering")
        shell_codes={m[1].decode("ascii"):int(m[2]) for _,m in client}
        registered_loop=result["original_event_loop_after_registration_verified"]
        success=(alive and trace.get("trace_complete_window") is True and registered_loop and
                 codes=={"before":1,"during":4,"after":1} and
                 shell_codes=={"before":1,"during":0,"after":1})
        result.update(shell_binder_ping_results=shell_codes,
                      same_domain_negative_control_verified=codes=={"before":1,"during":4,"after":1},
                      shell_binder_ping_verified=success,context_manager_registered=success,
                      binder_ping_verified=success,service_manager_started=success)
        if interface:
            descriptor=[(i,re.fullmatch(rb"r800-sm-shell-interface: (before|during|after)=(0|1|2|3|4|6[0-4])",l))
                        for i,l in enumerate(lines) if l.startswith(b"r800-sm-shell-interface:")]
            if len(descriptor)!=len(client) or any(not m for _,m in descriptor):
                raise ValueError("Incomplete independent interface probe")
            if [m[1] for _,m in descriptor]!=[m[1] for _,m in client]:
                raise ValueError("Mismatched interface probe phases")
            if any(not a[0]<b[0]<bound for a,b,bound in zip(client,descriptor,bounds)):
                raise ValueError("Invalid independent interface probe ordering")
            descriptor_codes={m[1].decode("ascii"):int(m[2]) for _,m in descriptor}
            result.update(shell_interface_results=descriptor_codes,
                          shell_interface_descriptor_verified=success and
                          descriptor_codes=={"before":1,"during":0,"after":1})
            if list_services:
                listed=[(i,re.fullmatch(rb"r800-sm-shell-list: (before|during|after)=([0-5]|6[0-4])",l))
                        for i,l in enumerate(lines) if l.startswith(b"r800-sm-shell-list:")]
                if len(listed)!=len(descriptor) or any(not m for _,m in listed):
                    raise ValueError("Incomplete independent list probe")
                if [m[1] for _,m in listed]!=[m[1] for _,m in descriptor]:
                    raise ValueError("Mismatched list probe phases")
                if any(not a[0]<b[0]<bound for a,b,bound in zip(descriptor,listed,bounds)):
                    raise ValueError("Invalid independent list probe ordering")
                list_codes={m[1].decode("ascii"):int(m[2]) for _,m in listed}
                ordinal={0:4,5:5}.get(list_codes.get("during"))
                passed=(result["shell_interface_descriptor_verified"] and ordinal is not None
                        and list_codes.get("before")==list_codes.get("after")==1)
                result.update(shell_list_results=list_codes,shell_list_services_verified=passed,
                              shell_list_transaction_code=ordinal if passed else None,
                              shell_list_self_registration_verified=passed,
                              shell_list_zero_priority_verified=passed)
                if lookup:
                    looked=[(i,re.fullmatch(rb"r800-sm-shell-lookup: (before|during|after)=([0-4]|1[0-7]|2[0-8]|3[01]|6[0-4])",l))
                            for i,l in enumerate(lines) if l.startswith(b"r800-sm-shell-lookup:")]
                    if len(looked)!=len(listed) or any(not m for _,m in looked):
                        raise ValueError("Incomplete independent lookup probe")
                    if [m[1] for _,m in looked]!=[m[1] for _,m in listed]:
                        raise ValueError("Mismatched lookup probe phases")
                    if any(not a[0]<b[0]<bound for a,b,bound in zip(listed,looked,bounds)):
                        raise ValueError("Invalid independent lookup probe ordering")
                    lookup_codes={m[1].decode("ascii"):int(m[2]) for _,m in looked}
                    lookup_pass=(passed and ordinal==5 and lookup_codes=={"before":1,"during":0,"after":1})
                    failure_codes={10:"missing_reply_bounds",11:"missing_status",12:"missing_union_header",
                                   13:"missing_parcel_layout",14:"missing_metadata",15:"missing_object_offsets",
                                   16:"missing_not_null",17:"missing_transaction_flags",
                                   20:"manager_reply_bounds",21:"manager_status",22:"manager_union_header",
                                   23:"manager_parcel_layout",24:"manager_metadata",25:"manager_object_offsets",
                                   26:"manager_handle_type",27:"manager_transaction_flags",28:"manager_transport",
                                   30:"returned_handle_interface",31:"returned_handle_ping"}
                    result.update(shell_lookup_results=lookup_codes,
                                  shell_lookup_failure_stage=failure_codes.get(lookup_codes.get("during")),
                                  shell_check_service_verified=lookup_pass,
                                  shell_missing_service_null_verified=lookup_pass,
                                  shell_returned_handle_interface_verified=lookup_pass,
                                  shell_returned_handle_ping_verified=lookup_pass)
    return result

def shell_client_context(permissions,raw,context_file):
    from r800_wear51_policy_boot import SHELL_BINDER_REQUIRED
    from r800_wear51_sm_labeled_image import resolve_labels
    if permissions.get("status")!="ORIGINAL_INIT_POLICY_RULES_OBSERVED_ONLY" or permissions.get("policy_sha256")!=sha(raw):
        raise ValueError("Missing original shell policy evidence")
    allowed={(r["source"],r["target"],r["class"],r["permission"]) for r in permissions["checks"]
             if r.get("unconditional_rule_observed") is True}
    missing=sorted(set(SHELL_BINDER_REQUIRED)-allowed)
    if missing:
        return None,missing
    contexts=resolve_labels(context_file,{"/system/bin/sh":stat.S_IFREG|0o555,
                                          "/system/bin/servicemanager":stat.S_IFREG|0o555})
    if contexts["/system/bin/sh"]!="u:object_r:shell_exec:s0":
        raise ValueError("Unexpected original shell executable label")
    return contexts["/system/bin/sh"],[]

def verify_stock_payload(image,original,work):
    # Re-read the exact original native binary and PT_INTERP from the
    # already audited immutable disk. No host mount or binary execution.
    from r800_wear51_sm_system import elf_interpreter
    service="/system/bin/servicemanager"
    interp="/system/bin/bootstrap/linker"
    if (original.get("original_pt_interp")!=interp or original.get("pt_interp_staged") is not True
            or original.get("safe_to_flash") is not False):
        raise ValueError("Matching original bootstrap interpreter required")
    debugfs=shutil.which("debugfs")
    if not debugfs or re.search(r'[\s"\\]',str(work)):
        raise ValueError("Unsafe original readback workspace")
    pins={service:original["servicemanager_sha256"],
          interp:original["bootstrap_members"][interp]["sha256"]}
    for index,(path,pin) in enumerate(pins.items()):
        out=work/("original-readback-"+str(index))
        subprocess.run([debugfs,"-R",f"dump {path} {out}",str(image)],check=True,capture_output=True,timeout=30)
        if not out.is_file() or not 0<out.stat().st_size<=4*1024**2:
            raise ValueError("Missing original ELF readback")
        raw=out.read_bytes()
        if sha(raw)!=pin or (path==service and elf_interpreter(raw)!=interp):
            raise ValueError("Original ELF identity mismatch")
        out.unlink()
    return pins

KMSG_SETUP=b"r800-sm-kmsg-setup: owner=0 group=1000 mode=0620"
KMSG_CHILD=b"r800-sm-kmsg-child: write=PASS domain=servicemanager uid=1000"
KMSG_PARENT=b"r800-sm-kmsg-parent: exit="

def inspect_kmsg(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    setup=[l for l in lines if l.startswith(b"r800-sm-kmsg-setup:")]
    child=[l for l in lines if l.startswith(b"r800-sm-kmsg-child:")]
    parents=[l for l in lines if l.startswith(KMSG_PARENT)]
    domain=[l for l in lines if l.startswith(SM_PREFIX)]
    if setup!=[KMSG_SETUP] or len(parents)!=1 or len(domain)!=1 or lines.count(STOCK_FORK)!=1:
        raise ValueError("Incomplete diagnostic kmsg observation")
    match=re.fullmatch(rb"r800-sm-kmsg-parent: exit=(0|6[0-4]|8[0-4])",parents[0])
    if not match or not lines.index(KMSG_SETUP)<lines.index(domain[0])<lines.index(parents[0])<lines.index(STOCK_FORK):
        raise ValueError("Invalid diagnostic kmsg sequence")
    code=int(match[1])
    if (code==0 and child!=[KMSG_CHILD]) or (code!=0 and child):
        raise ValueError("Inconsistent diagnostic kmsg result")
    if child and not lines.index(domain[0])<lines.index(child[0])<lines.index(parents[0]):
        raise ValueError("Invalid diagnostic kmsg write order")
    return {"guest_kmsg_system_group_configured":True,
            "diagnostic_sm_kmsg_write_verified":code==0,"diagnostic_sm_kmsg_exit":code,
            "original_sm_kmsg_write_verified":False}

NULL_PREFIX=b"r800-sm-null:"

def inspect_null(log,*,defer_fork=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[l for l in lines if l.startswith(NULL_PREFIX)]
    if len(markers)!=1:
        raise ValueError("Missing unique null-device comparison")
    match=re.fullmatch(rb"r800-sm-null: create=(0|3[1-4]|4[0-3]) access=(0|6[0-4]|8[6-9])",markers[0])
    if not match:
        raise ValueError("Invalid null-device result")
    created,access=map(int,match.groups())
    parents=[i for i,l in enumerate(lines) if l.startswith(KMSG_PARENT)]
    if len(parents)!=1 or parents[0]>=lines.index(markers[0]):
        raise ValueError("Invalid null-device ordering")
    ready=created==0 and access==0
    if (created!=0)!=(access==89) or (ready and not defer_fork and lines.count(STOCK_FORK)!=1) or (not ready and STOCK_FORK in lines):
        raise ValueError("Inconsistent null-device gate")
    if ready and STOCK_FORK in lines and lines.index(markers[0])>=lines.index(STOCK_FORK):
        raise ValueError("Original fork before null-device gate")
    return {"guest_null_created_by_diagnostic_ueventd":created==0,
            "diagnostic_sm_null_rw_verified":ready,"null_create_exit":created,
            "null_access_exit":access,"original_stdio_null_requested":ready}

URANDOM_PREFIX=b"r800-sm-urandom:"

def inspect_urandom(log,*,defer_fork=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[l for l in lines if l.startswith(URANDOM_PREFIX)]
    null=[l for l in lines if l.startswith(NULL_PREFIX)]
    if len(markers)!=1 or null!=[NULL_PREFIX+b" create=0 access=0"] or lines.index(null[0])>=lines.index(markers[0]):
        raise ValueError("Missing or unordered urandom comparison")
    match=re.fullmatch(rb"r800-sm-urandom: create=(0|3[1-4]|4[0-3]) access=(0|6[0-4]|9[0-4])",markers[0])
    if not match:
        raise ValueError("Invalid urandom diagnostic result")
    created,access=map(int,match.groups())
    ready=created==0 and access==0
    if (created!=0)!=(access==94) or (ready and not defer_fork and lines.count(STOCK_FORK)!=1) or (not ready and STOCK_FORK in lines):
        raise ValueError("Inconsistent urandom launch gate")
    if ready and STOCK_FORK in lines and lines.index(markers[0])>=lines.index(STOCK_FORK):
        raise ValueError("Original fork before urandom gate")
    return {"guest_urandom_created_by_diagnostic_ueventd":created==0,
            "diagnostic_sm_urandom_read_verified":ready,"urandom_create_exit":created,
            "urandom_access_exit":access,"synthetic_entropy_injected":False}

TIMER_PREFIX=b"r800-sm-timerfd:"

def inspect_timerfd(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[l for l in lines if l.startswith(TIMER_PREFIX)]
    random=[l for l in lines if l.startswith(URANDOM_PREFIX)]
    if len(markers)!=1 or random!=[URANDOM_PREFIX+b" create=0 access=0"] or lines.index(random[0])>=lines.index(markers[0]):
        raise ValueError("Missing or unordered timerfd diagnostic")
    match=re.fullmatch(rb"r800-sm-timerfd: roundtrip-exit=(0|6[0-4]|9[5-8])",markers[0])
    if not match:
        raise ValueError("Invalid timerfd diagnostic")
    code=int(match[1])
    if (code==0 and lines.count(STOCK_FORK)!=1) or (code!=0 and STOCK_FORK in lines):
        raise ValueError("Inconsistent timerfd launch gate")
    if code==0 and lines.index(markers[0])>=lines.index(STOCK_FORK):
        raise ValueError("Original fork before timerfd gate")
    return {"diagnostic_sm_timerfd_roundtrip_verified":code==0,"timerfd_probe_exit":code}

def entropy_failure(trace):
    failures=trace.get("failed_syscalls_tail",[])
    return (trace.get("status")=="VIRT_ORIGINAL_SM_SYSCALL_TRACE_ONLY" and
            trace.get("trace_complete_window") is True and
            any(a.get("name")=="getrandom" and a.get("errno")=="EAGAIN" and
                any(b.get("name")=="openat" and b.get("path")=="/dev/urandom" and
                    b.get("errno")=="ENOENT" and b.get("pid")==a.get("pid") and
                    b.get("seq")==a.get("seq",-2)+1 for b in failures) for a in failures))

def experiment(inventory,root,inputs,report,prior,*,nosuid=True,control=None,original=None,transition_control=None,kmsg_control=None,null_control=None,trace_control=None,urandom_control=None,shell_permissions=None):
    result={"status":"REVIEW_REQUIRED","guest_selinux_labels_verified":False,
            "policy_loaded":False,"service_manager_started":False,"safe_to_flash":False}
    result["diagnostic_disk_nosuid_requested"]=nosuid
    result["original_execution_requested"]=original is not None
    result["system_group_kmsg_requested"]=kmsg_control is not None
    result["null_device_comparison_requested"]=null_control is not None
    result["syscall_trace_comparison_requested"]=trace_control is not None
    result["urandom_comparison_requested"]=urandom_control is not None
    try:
        if urandom_control is not None and (trace_control is None or
                urandom_control.get("status")!="VIRT_WEAR51_ORIGINAL_SM_SYSCALL_DIAGNOSTIC_ONLY" or
                urandom_control.get("original_child_observation")!="r800-sm-original: child=signal code=6" or
                urandom_control.get("enforcing_verified") is not True or
                urandom_control.get("disk_hash_unchanged") is not True or
                urandom_control.get("image_sha256")!=report.get("image_sha256") or
                not entropy_failure(urandom_control.get("syscall_trace",{}))):
            raise ValueError("Matching live traced getrandom/urandom failure required")
        if trace_control is not None and (null_control is None or
                trace_control.get("status")!="REVIEW_REQUIRED" or
                trace_control.get("diagnostic_sm_null_rw_verified") is not True or
                trace_control.get("original_child_observation")!="r800-sm-original: child=signal code=6" or
                trace_control.get("original_child_cleanup_verified") is not True or
                trace_control.get("enforcing_verified") is not True or
                trace_control.get("disk_hash_unchanged") is not True or
                trace_control.get("image_sha256")!=report.get("image_sha256")):
            raise ValueError("Matching live null-device SIGABRT control required")
        if null_control is not None and (kmsg_control is None or
                null_control.get("status")!="REVIEW_REQUIRED" or
                null_control.get("diagnostic_sm_kmsg_write_verified") is not True or
                null_control.get("original_child_observation")!="r800-sm-original: child=signal code=6" or
                null_control.get("disk_hash_unchanged") is not True or
                null_control.get("image_sha256")!=report.get("image_sha256")):
            raise ValueError("Matching live kmsg SIGABRT control required")
        if kmsg_control is not None and (original is None or nosuid or
                kmsg_control.get("status")!="REVIEW_REQUIRED" or
                kmsg_control.get("original_child_observation")!="r800-sm-original: child=signal code=6" or
                kmsg_control.get("original_child_cleanup_verified") is not True or
                kmsg_control.get("enforcing_verified") is not True or
                kmsg_control.get("disk_hash_unchanged") is not True or
                kmsg_control.get("image_sha256")!=report.get("image_sha256")):
            raise ValueError("Matching original SIGABRT logging control required")
        if original is not None and (nosuid or not isinstance(transition_control,dict) or
                transition_control.get("status")!="VIRT_WEAR51_DIAGNOSTIC_SM_DOMAIN_ONLY" or
                transition_control.get("diagnostic_sm_all_canonical_prerequisites_verified") is not True or
                transition_control.get("disk_hash_unchanged") is not True or
                transition_control.get("image_sha256")!=report.get("image_sha256")):
            raise ValueError("Matching live canonical diagnostic transition required")
        if not nosuid and (not isinstance(control,dict) or
                control.get("status")!="VIRT_WEAR51_ORIGINAL_SM_EXT4_INIT_ACCESS_BOUNDARY_ONLY" or
                control.get("nosuid_transition_denial_verified") is not True or
                control.get("diagnostic_disk_hash_unchanged") is not True or
                control.get("disk_hash_unchanged") is not True or
                control.get("enforcing_verified") is not True or
                control.get("image_sha256")!=report.get("image_sha256") or
                control.get("safe_to_flash") is not False):
            raise ValueError("Matching live nosuid denial control required")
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
        if null_control is not None:
            from r800_wear51_policy_boot import exact_platform_rule
            data=(root/"original-plat-file-contexts").read_bytes()
            if sha(data)!=contexts["platform_file_contexts_sha256"]:
                raise ValueError("Original context identity mismatch")
            result["original_null_context"]=exact_platform_rule(data,b"/dev/null",b"u:object_r:null_device:s0",b"-c")
            if urandom_control is not None:
                result["original_urandom_context"]=exact_platform_rule(data,b"/dev/urandom",b"u:object_r:random_device:s0",b"-c")
        if (contexts["platform_file_contexts_sha256"]!=report["platform_file_contexts_sha256"] or
                prior["policy_sha256"]!=sha(raw) or prior["source_sha"]!=inventory["source_sha"] or
                prior["factory_sha256"]!=inventory["factory_sha256"] or
                report["guest_transport"]["image_sha256"]!=pin):
            raise ValueError("Original policy and transport identities differ")
        shell_context=None
        if shell_permissions is not None:
            if urandom_control is None:
                raise ValueError("Shell client requires traced original ServiceManager comparison")
            context_file=root/"original-plat-file-contexts"
            if sha(context_file.read_bytes())!=contexts["platform_file_contexts_sha256"]:
                raise ValueError("Original context identity mismatch")
            shell_context,missing=shell_client_context(shell_permissions,raw,context_file)
            result["shell_client_missing_policy_rules"]=missing
            result["shell_client_requested"]=shell_context is not None
        labels=label_plan(report)
        manifest="".join(p+" "+v+"\n" for p,v in labels.items()).encode("ascii")
        if len(manifest)>=16384:
            raise ValueError("Label manifest too large")
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        run_kernel,run_pin=kernel,kpin
        if trace_control is not None:
            from r800_qemu_sm_trace import verify_inputs as verify_trace_inputs
            run_kernel,run_pin,provenance,names=verify_trace_inputs(inputs,cfg,kpin)
            result["trace_kernel_provenance"]=provenance
            result["comparison_uninstrumented_kernel_sha256"]=kpin
        if not nosuid and (control.get("kernel_sha256")!=kpin or control.get("policy_sha256")!=sha(raw)):
            raise ValueError("Comparison kernel or policy differs from control")
        if report["guest_transport"]["kernel_sha256"]!=kpin:
            raise ValueError("Transport kernel identity differs")
        pid1=inputs/"policy-pid1-sm-disk"
        diagnostic=(pid1/"init").read_bytes()
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",raw,
            {"galwear-sm-labels.list":manifest,
             "galwear-sm-shell-client":b"enabled" if shell_context else b"disabled",
             "galwear-sm-mount-mode":b"original-service-urandom" if urandom_control is not None else
                 b"original-service-null" if null_control is not None else
                 b"original-service-kmsg" if kmsg_control is not None else
                 b"original-service" if original is not None else
                 b"nosuid-control" if nosuid else b"diagnostic-transition"})
        if sha(diagnostic)!=init_sha or (not nosuid and control.get("init_sha256")!=init_sha):
            raise ValueError("Diagnostic inode identity mismatch")
        with tempfile.TemporaryDirectory(prefix="wear51-sm-disk-policy-",dir=root) as tmp:
            work=Path(tmp)
            if original is not None:
                if (transition_control.get("kernel_sha256")!=kpin or
                    transition_control.get("policy_sha256")!=sha(raw) or
                    transition_control.get("init_sha256")!=init_sha):
                    raise ValueError("Original comparison control identity mismatch")
                result["original_elf_readback_sha256"]=verify_stock_payload(image,original,work)
                if kmsg_control is not None and any(kmsg_control.get(k)!=v for k,v in (
                    ("kernel_sha256",kpin),("policy_sha256",sha(raw)),("init_sha256",init_sha),
                    ("original_elf_readback_sha256",result["original_elf_readback_sha256"]))):
                    raise ValueError("Logging comparison inputs differ")
                if null_control is not None and any(null_control.get(k)!=v for k,v in (
                    ("kernel_sha256",kpin),("policy_sha256",sha(raw)),("init_sha256",init_sha),
                    ("original_elf_readback_sha256",result["original_elf_readback_sha256"]))):
                    raise ValueError("Null comparison inputs differ")
                if trace_control is not None and any(trace_control.get(k)!=v for k,v in (
                    ("kernel_sha256",kpin),("policy_sha256",sha(raw)),("init_sha256",init_sha),
                    ("original_elf_readback_sha256",result["original_elf_readback_sha256"]))):
                    raise ValueError("Trace comparison inputs differ")
                if urandom_control is not None and any(urandom_control.get(k)!=v for k,v in (
                    ("kernel_sha256",run_pin),("policy_sha256",sha(raw)),("init_sha256",init_sha),
                    ("original_elf_readback_sha256",result["original_elf_readback_sha256"]))):
                    raise ValueError("Urandom comparison inputs differ")
            diag,diag_report=build_diagnostic_disk(work/"diagnostic-disk",diagnostic,init_sha,labels,shell_context=shell_context)
            result["diagnostic_disk"]=diag_report
            diag_pin=diag_report["image_sha256"]
            cpio,log=work/"initramfs.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,kernel_sha256=run_pin,policy_sha256=sha(raw),
                          init_sha256=init_sha,label_manifest_sha256=sha(manifest),guest_launch_attempted=True)
            try:
                args=command(run_kernel,cpio,[{"name":"sm_payload","path":image,"bytes":SIZE},
                    {"name":"sm_diag","path":diag,"bytes":diag_report["image_bytes"]}])
                if original is not None:
                    args=original_command(args)
                    result["original_guest_unthrottled_kmsg_requested"]=True
                live=observe_boot(args,log)
                data=log.read_bytes()
                markers=inspect_init_transition(data)
                markers.update(inspect_sm_prerequisites(data))
                markers.update(inspect_ueventd_creation(data,dev_root_label=True))
                markers.update(inspect_dev_root_label(data))
                result.update(live,**markers,policy_loaded=True,enforcing_verified=True)
                if not all(markers[k] for k in ("selinux_status_page_verified","init_binder_version_verified",
                    "ueventd_diagnostic_creation_verified","dev_root_label_verified")):
                    raise ValueError("Combined Binder prerequisites failed")
                labels_result=inspect_disk_labels(data,labels,nosuid=nosuid)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-12000:].decode("utf-8","replace")
                verify_image(image,pin)
                result["disk_hash_unchanged"]=True
                verify_disk(diag,diag_pin)
                result["diagnostic_disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if (sha(kernel_bytes(kernel))!=kpin or sha(kernel_bytes(run_kernel))!=run_pin or
                    verified_blob(inventory,root)!=raw or verified_transition_contexts(inventory,root)!=contexts):
                raise ValueError("Combined policy inputs changed")
            status=("VIRT_WEAR51_DIAGNOSTIC_SM_DOMAIN_ONLY" if labels_result["diagnostic_sm_all_canonical_prerequisites_verified"]
                    else "VIRT_WEAR51_ORIGINAL_SM_EXT4_INIT_ACCESS_BOUNDARY_ONLY")
            if not nosuid and not labels_result["diagnostic_sm_all_canonical_prerequisites_verified"]:
                status="REVIEW_REQUIRED"
            result.update(labels_result,status=status)
            if original is not None:
                result["status"]="REVIEW_REQUIRED"
                if not labels_result["diagnostic_sm_all_canonical_prerequisites_verified"]:
                    raise ValueError("Original same-guest prerequisite comparison failed")
                if null_control is not None:
                    result.update(inspect_null(data,defer_fork=urandom_control is not None))
                    if not result["diagnostic_sm_null_rw_verified"]:
                        raise ValueError("Null-device prerequisites failed; original not attempted")
                if urandom_control is not None:
                    result.update(inspect_urandom(data,defer_fork=True))
                    if not result["diagnostic_sm_urandom_read_verified"]:
                        raise ValueError("Urandom prerequisites failed; original not attempted")
                    result.update(inspect_timerfd(data))
                    if not result["diagnostic_sm_timerfd_roundtrip_verified"]:
                        raise ValueError("Timerfd prerequisites failed; original not attempted")
                result.update(inspect_original(data))
                if kmsg_control is not None:
                    result.update(inspect_kmsg(data))
                if trace_control is not None:
                    from r800_qemu_sm_trace import inspect as inspect_trace
                    result["syscall_trace"]=inspect_trace(data,names)
                    result["status"]="VIRT_WEAR51_ORIGINAL_SM_SYSCALL_DIAGNOSTIC_ONLY"
                    if urandom_control is not None:
                        result["original_entropy_failure_reobserved"]=entropy_failure(result["syscall_trace"]) if result["syscall_trace"]["trace_complete_window"] else None
                        result["original_timerfd_enosys_observed"]=b"servicemanager: Failed to timerfd_create: fd: -1 err: 38" in data
                        result["status"]="VIRT_WEAR51_ORIGINAL_SM_TIMERFD_COMPARISON_ONLY"
                        result.update(inspect_binder_ping(data,result["syscall_trace"],result,shell=shell_context is not None,interface=shell_context is not None,list_services=shell_context is not None,lookup=shell_context is not None))
                        if result["binder_ping_verified"]:
                            result["status"]="VIRT_WEAR51_ORIGINAL_SM_BINDER_PING_ONLY"
                elif result["original_executable_launched"]:
                    result["status"]="VIRT_WEAR51_ORIGINAL_SM_PROCESS_OBSERVED_ONLY"
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
