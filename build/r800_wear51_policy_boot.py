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
from r800_qemu_selinux_transition import make_archive
from r800_qemu_guest_abi import verify_baseline, read_bounded_json
from r800_qemu_property_kernel import verify_config
from r800_qemu_rootfs_preflight import command, verify_archive
from r800_qemu_system_init import observe_boot, kernel_bytes, classify_console, MAX_LOG
from r800_qemu_user_init import EXPECTED, HEARTBEAT_PREFIX

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def stage_original(image,pin,record,root):
    part=re.sub(r"_[ab]$","",record["partition"])
    if part=="system":
        stage_console_contexts(image,pin,record,root)
        return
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

MAX_CONTEXTS=4*1024*1024
CONSOLE_CONTEXT=b"u:object_r:console_device:s0"
LABEL_MARKER=b"r800-wear51-label: console="+CONSOLE_CONTEXT

def stage_console_contexts(image,pin,record,root):
    if pin!=record["image_sha256"]:
        raise ValueError("Original system pin mismatch")
    path,m=original_member({record["partition"]:record},"system","plat_file_contexts")
    tool=shutil.which("debugfs")
    if not tool:
        raise ValueError("debugfs unavailable")
    with tempfile.TemporaryDirectory(prefix="wear51-context-read-",dir=root) as tmp:
        work=Path(tmp)
        private=work/"partition.img"
        snapshot_image(image,private,pin)
        raw=ext4_member(tool,private,path,MAX_CONTEXTS,work)
        if raw is None or len(raw)!=m["bytes"] or sha(raw)!=m["sha256"]:
            raise ValueError("Original platform file contexts mismatch")
        if digest(private,4*1024**3)["sha256"]!=pin or digest(image,4*1024**3)["sha256"]!=pin:
            raise ValueError("System changed")
        with (root/"original-plat-file-contexts").open("xb") as out:
            out.write(raw)

def exact_platform_rule(raw,path,context,qualifier=None):
    if not 0<len(raw)<=MAX_CONTEXTS or b"\0" in raw:
        raise ValueError("Invalid platform file contexts")
    rules=[fields for line in raw.splitlines()
           if (fields:=line.split(b"#",1)[0].split()) and fields[0]==path]
    accepted=[[path,context]]
    if qualifier:
        accepted.append([path,qualifier,context])
    if len(rules)!=1 or rules[0] not in accepted:
        raise ValueError("Expected exact original platform rule: "+path.decode("ascii"))
    return context.decode("ascii")

def exact_console_rule(raw):
    """Only accept a single literal platform rule for the character device."""
    if not 0<len(raw)<=MAX_CONTEXTS or b"\0" in raw:
        raise ValueError("Invalid platform file contexts")
    rules=[]
    for line in raw.splitlines():
        fields=line.split(b"#",1)[0].split()
        if fields and fields[0]==b"/dev/console":
            rules.append(fields)
    if len(rules)!=1 or rules[0] not in (
            [b"/dev/console",CONSOLE_CONTEXT],
            [b"/dev/console",b"-c",CONSOLE_CONTEXT]):
        raise ValueError("Expected exact original platform /dev/console rule")
    return CONSOLE_CONTEXT.decode("ascii")

def verified_console_context(inventory,root):
    _,m=original_member(inventory["partitions"],"system","plat_file_contexts")
    path=root/"original-plat-file-contexts"
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=MAX_CONTEXTS:
        raise ValueError("Missing original platform file contexts")
    raw=path.read_bytes()
    if len(raw)!=m["bytes"] or sha(raw)!=m["sha256"]:
        raise ValueError("Staged platform file contexts changed")
    return {"platform_file_contexts_sha256":sha(raw),
            "platform_console_context":exact_console_rule(raw),
            "full_split_context_resolution_verified":False}

def verified_transition_contexts(inventory,root):
    report=verified_console_context(inventory,root)
    raw=(root/"original-plat-file-contexts").read_bytes()
    if sha(raw)!=report["platform_file_contexts_sha256"]:
        raise ValueError("Platform file contexts changed")
    report.update(init_exec_context=exact_platform_rule(raw,b"/system/bin/init",
                  b"u:object_r:init_exec:s0",b"--"),
                  kmsg_context=exact_platform_rule(raw,b"/dev/kmsg",
                  b"u:object_r:kmsg_device:s0",b"-c"))
    return report

TRANSITION_MARKERS=[
    b"r800-wear51-transition: tmpfs-dev=ready",
    b"r800-wear51-transition: domain=u:r:init:s0 enforce=1",
    b"r800-wear51-transition: PASS diagnostic-only stock-init=not-started",
]

def inspect_init_transition(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    if [line for line in lines if line.startswith(b"r800-wear51-transition:")]!=TRANSITION_MARKERS:
        raise ValueError("Unexpected init transition diagnostic sequence")
    startup=EXPECTED.rstrip(b"\n")
    loads=[i for i,line in enumerate(lines) if line.startswith(b"audit: type=1403 ")]
    if (lines.count(startup)!=1 or len(loads)!=1 or
            not lines[loads[0]].endswith(b"lsm=selinux res=1") or
            not lines.index(startup)<lines.index(TRANSITION_MARKERS[0])<loads[0]<lines.index(TRANSITION_MARKERS[1])):
        raise ValueError("Missing ordered original policy load evidence")
    if any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(TRANSITION_MARKERS[-1])]):
        raise ValueError("Heartbeat before transition completion")
    classify_console(lines)
    return {"init_domain_entered":True,"diagnostic_executable_only":True,
            "kmsg_diagnostics_verified":True,"android_init_started":False}

def verify_compat_policy_config(cfg,pin):
    from r800_qemu_virt_contract import PROPERTY_REQUIRED, PROPERTY_FORBIDDEN, NO_BLOCK_TRANSPORT
    if (cfg.get("status")!="VIRT_CONFIG_STATIC_ONLY" or cfg.get("profile")!="compat-policy"
            or cfg.get("compiled_kernel_sha256")!=pin or cfg.get("safe_to_flash") is not False
            or cfg.get("arm32_compat_configured") is not True
            or cfg.get("eventfd_configured") is not True or cfg.get("epoll_configured") is not True
            or cfg.get("property_event_loop_configured") is not True
            or not set(PROPERTY_REQUIRED+("COMPAT",))<=set(cfg.get("required",[]))
            or not set(PROPERTY_FORBIDDEN+NO_BLOCK_TRANSPORT)<=set(cfg.get("disabled",[]))):
        raise ValueError("Matching isolated SELinux COMPAT configuration required")
    return cfg

UEVENTD_REQUIRED_RULES={
    ("init","init","process","setexec"),
    ("init","ueventd","process","transition"),
    ("ueventd","init_exec","file","entrypoint"),
    ("ueventd","ueventd","process","setfscreate"),
    ("ueventd","binder_device","chr_file","create"),
    ("ueventd","binder_device","chr_file","getattr"),
}

DEV_ROOT_REQUIRED_RULES={
    ("init","tmpfs","dir","relabelfrom"),
    ("init","device","dir","relabelto"),
    ("ueventd","device","dir","search"),
    ("ueventd","device","dir","write"),
    ("ueventd","device","dir","add_name"),
}

def original_dev_root_context(raw):
    """Recognize only the standard literal or Android /dev subtree rule.
    This is not a full split-file-context resolver."""
    if not 0<len(raw)<=MAX_CONTEXTS or b"\0" in raw:
        raise ValueError("Invalid platform file contexts")
    rules=[fields for line in raw.splitlines()
           if (fields:=line.split(b"#",1)[0].split())
           and fields[0] in (b"/dev",b"/dev(/.*)?")]
    context=b"u:object_r:device:s0"
    if not rules or len({r[0] for r in rules})!=len(rules):
        raise ValueError("Missing or duplicate original /dev root rules")
    if any(r not in ([r[0],context],[r[0],b"-d",context]) for r in rules):
        raise ValueError("Unexpected original /dev root context")
    return context.decode("ascii")

def inspect_dev_root_label(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-dev-root:")]
    passed=b"r800-dev-root: label=PASS context=u:object_r:device:s0"
    failed=b"r800-dev-root: label=FAIL"
    creation=[line for line in lines if line.startswith(b"r800-ueventd:")]
    status=[line for line in lines if line.startswith(b"r800-sm-prereq: selinux-status=")]
    if (len(markers)!=1 or markers[0] not in (passed,failed) or
            len(creation)!=1 or len(status)!=1 or
            not lines.index(status[0])<lines.index(markers[0])<lines.index(creation[0])):
        raise ValueError("Invalid /dev root label evidence")
    if (markers[0]==failed)!=(creation[0]==b"r800-ueventd: create=FAIL exit=44"):
        raise ValueError("Inconsistent /dev root and ueventd observations")
    return {"dev_root_label_verified":markers[0]==passed,
            "dev_root_label_observation":markers[0].decode("ascii")}

def inspect_ueventd_creation(log,*,dev_root_label=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-ueventd:")]
    passed=b"r800-ueventd: create=PASS domain=u:r:ueventd:s0"
    sm=[i for i,line in enumerate(lines) if line.startswith(b"r800-sm-prereq:")]
    if (len(markers)!=1 or len(sm)!=3 or
            not sm[0]<lines.index(markers[0])<sm[1] or
            (markers[0]!=passed and not re.fullmatch(rb"r800-ueventd: create=FAIL exit=(?:3[1-4]|4[0-4])" if dev_root_label else
                 rb"r800-ueventd: create=FAIL exit=(?:3[1-4]|4[0-3])",markers[0]))):
        raise ValueError("Invalid ueventd creation evidence")
    if markers[0]!=passed and lines[sm[1]]!=b"r800-sm-prereq: binder=FAIL label":
        raise ValueError("Binder result inconsistent with ueventd failure")
    return {"ueventd_diagnostic_creation_verified":markers[0]==passed,
            "original_ueventd_executed":False,
            "ueventd_creation_observation":markers[0].decode("ascii")}

def inspect_sm_prerequisites(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-sm-prereq:")]
    statuses=(b"r800-sm-prereq: selinux-status=PASS version=1 enforcing=1",
              b"r800-sm-prereq: selinux-status=FAIL")
    binders=(b"r800-sm-prereq: binder=PASS version=8",
             b"r800-sm-prereq: binder=FAIL label",b"r800-sm-prereq: binder=FAIL open",
             b"r800-sm-prereq: binder=FAIL ioctl")
    if (len(markers)!=3 or markers[0] not in statuses or markers[1] not in binders
            or markers[2]!=b"r800-sm-prereq: observation-complete"
            or lines.index(TRANSITION_MARKERS[-1])>=lines.index(markers[0])
            or any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(markers[-1])])):
        raise ValueError("Invalid ServiceManager prerequisite observations")
    return {"selinux_status_page_verified":markers[0]==statuses[0],
            "init_binder_version_verified":markers[1]==binders[0],
            "binder_observation":markers[1].decode("ascii"),
            "service_manager_started":False,"context_manager_registered":False,
            "original_libselinux_executed":False}

def inspect_property_storage(log,create_mode="default"):
    if create_mode not in ("default","device"):
        raise ValueError("Invalid property storage creation mode")
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-property-storage:")]
    if len(markers)!=1 or not re.fullmatch(rb"r800-property-storage: exit=(?:[0-9]|1[0-9]|2[0-9]|3[01])",markers[0]):
        raise ValueError("Invalid property storage observation")
    start=b"r800-sm-prereq: observation-complete"
    if lines.count(start)!=1 or lines.index(start)>=lines.index(markers[0]):
        raise ValueError("Property storage outside prerequisite window")
    if any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(markers[0])]):
        raise ValueError("Property storage after heartbeat")
    code=int(markers[0].rsplit(b"=",1)[1])
    directory=[line for line in lines if line.startswith(b"r800-property-dir:")]
    initial=final=None
    if directory:
        initial=re.fullmatch(rb"r800-property-dir: initial=(u:[A-Za-z0-9_:]+) uid=([0-9]+) gid=([0-9]+) mode=([0-7]{4})",directory[0])
        if not initial or len(directory)>2 or not lines.index(start)<lines.index(directory[0])<lines.index(markers[0]):
            raise ValueError("Invalid property directory initial observation")
        if len(directory)==2:
            final=re.fullmatch(rb"r800-property-dir: final=properties_device restore=([01]) mode=0711",directory[1])
            if not final or not lines.index(directory[0])<lines.index(directory[1])<lines.index(markers[0]):
                raise ValueError("Invalid property directory final observation")
            if initial[2]!=b"0" or initial[3]!=b"0":
                raise ValueError("Property directory ownership inconsistent")
            if final[1]==b"0" and initial[1]!=b"u:object_r:properties_device:s0":
                raise ValueError("Unexpected unmodified directory label")
    creation=[line for line in lines if line.startswith(b"r800-property-create:")]
    expected=[b"r800-property-create: directory-fscreate=PASS child-exit=0",
              b"r800-property-create: file-device-fscreate=PASS child-exit=0" if create_mode=="device"
              else b"r800-property-create: file-default-create=PASS child-exit=0"]
    if creation!=expected[:len(creation)] or len(creation)>2:
        raise ValueError("Invalid property creation observations")
    if any(not lines.index(start)<lines.index(x)<lines.index(markers[0]) for x in creation):
        raise ValueError("Property creation outside observation window")
    if directory and (not creation or lines.index(creation[0])>=lines.index(directory[0])):
        raise ValueError("Missing prior directory creation evidence")
    if final and (final[1]!=b"0" or (len(creation)==2 and lines.index(directory[1])>=lines.index(creation[1]))):
        raise ValueError("Unexpected directory relabel or file creation order")
    files=[line for line in lines if line.startswith(b"r800-property-file:")]
    file_initial=file_final=None
    if files:
        file_initial=re.fullmatch(rb"r800-property-file: initial=(u:[A-Za-z0-9_:]+)",files[0])
        if (not file_initial or len(files)>2 or creation!=expected or not final or
                not lines.index(creation[1])<lines.index(files[0])<lines.index(markers[0])):
            raise ValueError("Invalid property file initial observation")
        if create_mode=="device" and file_initial[1]!=b"u:object_r:device:s0":
            if code!=29 or len(files)!=1:
                raise ValueError("Unexpected device creation context")
        if len(files)==2:
            file_final=re.fullmatch(rb"r800-property-file: final=property_info restore=([01])",files[1])
            if not file_final or not lines.index(files[0])<lines.index(files[1])<lines.index(markers[0]):
                raise ValueError("Invalid property file final observation")
            if (file_initial[1]==b"u:object_r:property_info:s0")!=(file_final[1]==b"0"):
                raise ValueError("Inconsistent property file restore evidence")
    if code==0 and (not final or creation!=expected or not file_final):
        raise ValueError("Successful property storage requires directory and final file evidence")
    return {"property_storage_verified":code==0,"property_storage_exit":code,
            "property_directory_initial_context":initial[1].decode("ascii") if initial else None,
            "property_directory_initial_mode":initial[4].decode("ascii") if initial else None,
            "property_directory_initial_uid":int(initial[2]) if initial else None,
            "property_directory_initial_gid":int(initial[3]) if initial else None,
            "property_directory_label_verified":final is not None,
            "property_directory_restore_performed":bool(int(final[1])) if final else None,
            "property_directory_fscreate_verified":len(creation)>=1,
            "property_file_fscreate_verified":create_mode=="device" and len(creation)==2 and file_initial is not None and file_initial[1]==b"u:object_r:device:s0",
            "property_file_default_create_verified":create_mode=="default" and len(creation)==2,
            "property_file_create_mode":create_mode,
            "property_file_initial_context":file_initial[1].decode("ascii") if file_initial else None,
            "property_file_label_verified":file_final is not None,
            "property_file_restore_performed":bool(int(file_final[1])) if file_final else None,
            "property_area_initialized":False,"property_service_ready_verified":False}

def inspect_property_guest_linkage(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    disk=b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1"
    storage=b"r800-property-storage: exit=0"
    platform=b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt"
    if (lines.count(platform)!=1 or lines.count(disk)!=1 or
            not lines.index(platform)<lines.index(disk)<lines.index(TRANSITION_MARKERS[0])):
        raise ValueError("Missing ordered property platform/disk evidence")
    rows=[line for line in lines if line.startswith(b"r800-property-guest:")]
    result={"property_guest_platform_verified_by_pid1":True,
            "property_guest_disk_verified":True,"property_guest_linkage_verified":False,
            "property_area_initialized":False,"property_service_ready_verified":False}
    if not rows:
        if storage in lines:
            raise ValueError("Missing guest linkage observation after storage")
        return result
    if lines.count(storage)!=1 or not all(lines.index(storage)<lines.index(x) for x in rows) or any(
            x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(rows[-1])]):
        raise ValueError("Guest linkage outside storage observation window")
    final=re.fullmatch(rb"r800-property-guest: exit=([0-9]|1[01])",rows[-1])
    if not final:
        raise ValueError("Invalid property guest final marker")
    code=int(final[1])
    devices=b"r800-property-guest: devices=PASS labels=PASS"
    linked=b"r800-property-guest: linkage=PASS symbols=6 positive-exit=70 negative-exit=71 domain=shell uid=2000"
    if code==0 and rows!=[devices,linked,rows[-1]]:
        raise ValueError("Missing complete guest linkage evidence")
    if code and linked in rows:
        raise ValueError("Contradictory guest linkage evidence")
    errno_rows=[x for x in rows[:-1] if b" errno=" in x]
    if errno_rows:
        match=re.fullmatch(rb"r800-property-guest: child=exit code=81 errno=([1-9][0-9]{0,3})",errno_rows[0])
        if (len(errno_rows)!=1 or not match or int(match[1])>4095 or code!=8 or
                rows!=[devices,errno_rows[0],rows[-1]]):
            raise ValueError("Invalid property guest exec errno evidence")
        result["property_guest_exec_errno"]=int(match[1])
    elif len(rows)>3 or any(x!=devices and not re.fullmatch(rb"r800-property-guest: child=(?:exit|signal) code=[0-9]{1,3}",x)
                               for x in rows[:-1] if x!=linked):
        raise ValueError("Unexpected guest linkage marker")
    result.update(property_guest_linkage_exit=code,property_guest_linkage_verified=code==0,
                  property_guest_symbols_resolved=6 if code==0 else 0,
                  property_guest_linkage_domain="shell" if code==0 else None,
                  property_guest_negative_control_verified=code==0,
                  property_guest_linkage_transport="waitpid" if code==0 else None)
    return result

def inspect_property_writer_labels(log,*,device=False):
    """Separate observation, not an initialized Bionic property area."""
    lines=log.replace(b"\r\n",b"\n").splitlines()
    prefix=b"r800-property-device-label:" if device else b"r800-property-writer-label:"
    rows=[line for line in lines if line.startswith(prefix)]
    linked=b"r800-property-writer-label: exit=0" if device else b"r800-property-guest: exit=0"
    field="property_writer_device_control" if device else "property_writer_label_control"
    allowed="property_writer_device_relabel_allowed" if device else "property_writer_default_relabel_allowed"
    initial=b"device" if device else b"properties_device"
    result={field+"_verified":False,field+"_outcomes":{},allowed:False}
    if device:
        result.update(property_writer_serial_retained_in_tmpfs=False,
                      property_writer_serial_unlink_denied=False,
                      property_writer_device_cleanup_complete=False)
    if not rows:
        if linked in lines:
            raise ValueError("Missing property writer label control")
        return result
    if (lines.count(linked)!=1 or len(rows)>3 or len(set(rows))!=len(rows) or
            not all(lines.index(linked)<lines.index(x) for x in rows) or
            any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(rows[-1])])):
        raise ValueError("Invalid property writer label observation window")
    final=re.fullmatch(prefix+rb" exit=([0-6])",rows[-1])
    if not final:
        raise ValueError("Invalid property writer label final marker")
    code=int(final[1])
    outcomes={}
    for target,row in zip(("serial","debug"),rows[:-1]):
        match=re.fullmatch(prefix+rb" target="+target.encode()+
            rb" initial="+initial+rb" errno=(0|1|13) cleanup=PASS",row)
        if match:
            outcomes[target]=int(match[1])
            continue
        retained=(prefix+b" target=serial initial=device errno=0 cleanup=DENIED_RETAINED unlink_errno=13 tmpfs=1")
        if device and target=="serial" and row==retained:
            outcomes[target]=0
            result.update(property_writer_serial_retained_in_tmpfs=True,
                          property_writer_serial_unlink_denied=True)
            continue
        failure=re.fullmatch(prefix+rb" target="+target.encode()+
            rb" failure child=([0-9]{1,3}) label=([01]) metadata=([01]) stat_errno=([0-9]{1,4}) unlink_errno=([0-9]{1,4}) after_errno=([0-9]{1,4})",row)
        if not device or not failure or code!=4 or row!=rows[-2]:
            raise ValueError("Invalid property writer target evidence")
        child,label,metadata,stat_err,unlink_err,after_err=map(int,failure.groups())
        if (child>255 or max(stat_err,unlink_err,after_err)>4095 or
                (metadata and stat_err) or
                (child in (0,1,13) and label and metadata and not unlink_err and after_err==2)):
            raise ValueError("Contradictory property device failure")
        result["property_writer_device_failure"]={
            "target":target,"child_exit":child,"label_verified":bool(label),
            "metadata_verified":bool(metadata),"stat_errno":stat_err,
            "unlink_errno":unlink_err,"after_errno":after_err}
    if code==0 and set(outcomes)!={"serial","debug"}:
        raise ValueError("Incomplete property writer label control")
    result.update({field+"_exit":code,field+"_verified":code==0,
                   field+"_outcomes":outcomes,allowed:code==0 and all(v==0 for v in outcomes.values())})
    if device:
        result["property_writer_device_cleanup_complete"]=code==0 and not result["property_writer_serial_retained_in_tmpfs"]
    return result

def inspect_property_writer_entry(log,*,area=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    platform=b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt"
    disk=b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1"
    marker=b"r800-property-writer-entry: PASS pid=1 abi=arm domain=init uid=0 symbols=6 area=not-initialized"
    nodes=b"r800-property-writer-devices: nodes=PASS null=1 urandom=1"
    verified=b"r800-property-writer-devices: init-verified=PASS null=1 urandom=1"
    if (lines.count(disk)!=1 or lines.count(marker)!=1 or any(lines.count(x)!=1 for x in TRANSITION_MARKERS) or
            [x for x in lines if x.startswith(b"r800-property-writer-devices:")]!=[nodes,verified] or
            not lines.index(disk)<lines.index(nodes)<lines.index(TRANSITION_MARKERS[0])<
                lines.index(TRANSITION_MARKERS[-1])<lines.index(verified)<lines.index(marker)):
        raise ValueError("Invalid dynamic PID1 early device evidence")
    if (lines.count(platform)!=1 or lines.count(disk)!=1 or
            [x for x in lines if x.startswith(b"r800-property-writer-entry:")]!=[marker] or
            not lines.index(platform)<lines.index(disk)<lines.index(TRANSITION_MARKERS[0])<
                lines.index(TRANSITION_MARKERS[-1])<lines.index(marker) or
            any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(marker)]) or
            any(x.startswith((b"r800-property-storage:",b"r800-property-guest:",b"r800-property-writer-label:",
                              b"r800-property-device-label:")) for x in lines)):
        raise ValueError("Invalid isolated dynamic PID1 entry evidence")
    if not area and any(x.startswith((b"r800-property-area:",b"r800-property-area-call:",
                                      b"r800-property-lifecycle:",b"r800-property-lifecycle-reader:",
                                      b"r800-property-wait:",b"r800-property-wait-reader:",
                                      b"r800-property-socket:",b"r800-property-protocol:")) for x in lines):
        raise ValueError("Unexpected property initialization in entry-only boot")
    return {"property_writer_entry_verified":True,"property_writer_entry_domain":"init",
            "property_writer_early_device_labels_verified":True,
            "property_writer_early_device_open_verified":True,
            "property_writer_entry_symbols_resolved":6,"property_area_initialized":False,
            "property_service_ready_verified":False}

def inspect_property_writer_area(log,*,lifecycle=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    result=inspect_property_writer_entry(log,area=True)
    entry=b"r800-property-writer-entry: PASS pid=1 abi=arm domain=init uid=0 symbols=6 area=not-initialized"
    calls=[x for x in lines if x.startswith(b"r800-property-area-call:")]
    done=[x for x in lines if x.startswith(b"r800-property-area:")]
    marker=b"r800-property-area: PASS contexts=393 serial=1 labels=1 probe=absent socket=absent"
    if (len(calls)!=1 or not re.fullmatch(rb"r800-property-area-call: rc=0 errno=[0-9]{1,4} fscreate-reset=1",calls[0]) or
            done!=[marker] or not lines.index(entry)<lines.index(calls[0])<lines.index(marker) or
            any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(marker)])):
        raise ValueError("Invalid original Bionic property area initialization evidence")
    if not lifecycle and any(x.startswith((b"r800-property-lifecycle:",b"r800-property-lifecycle-reader:",
                                             b"r800-property-wait:",b"r800-property-wait-reader:",
                                             b"r800-property-socket:",b"r800-property-protocol:")) for x in lines):
        raise ValueError("Unexpected later property experiment in area-only boot")
    result.update(property_area_initialized=True,property_area_context_count=393,
                  property_area_labels_verified=True,property_area_serial_verified=True,
                  property_area_probe_absent=True,property_service_ready_verified=False)
    return result

def inspect_property_lifecycle(log,*,wait=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    result=inspect_property_writer_area(log,lifecycle=True)
    area=b"r800-property-area: PASS contexts=393 serial=1 labels=1 probe=absent socket=absent"
    readers=[x for x in lines if x.startswith(b"r800-property-lifecycle-reader:")]
    expected=[f"r800-property-lifecycle-reader: phase={i} exit={90+i}".encode() for i in range(3)]
    final=[x for x in lines if x.startswith(b"r800-property-lifecycle:")]
    if readers!=expected or len(final)!=1:
        raise ValueError("Missing or invalid separate-exec property reader evidence")
    match=re.fullmatch(rb"r800-property-lifecycle: PASS add=1 update=1 serial-before=([0-9]{1,10}) serial-after=([0-9]{1,10}) readers=3 labels=1 socket=absent",final[0])
    if not match:
        raise ValueError("Invalid property lifecycle marker")
    before,after=map(int,match.groups())
    order=[lines.index(x) for x in [area,*readers,final[0]]]
    if (before==after or max(before,after)>0xffffffff or order!=sorted(order) or
        any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:order[-1]])):
        raise ValueError("Invalid property lifecycle order or serial")
    if not wait and any(x.startswith((b"r800-property-wait:",b"r800-property-wait-reader:",
                                      b"r800-property-socket:",b"r800-property-protocol:")) for x in lines):
        raise ValueError("Unexpected later property experiment in lifecycle-only boot")
    result.update(property_lifecycle_verified=True,property_add_verified=True,property_update_verified=True,
                  property_read_fresh_exec_verified=True,property_reader_absence_verified=True,
                  property_reader_count=3,property_serial_before=before,property_serial_after=after)
    return result

def inspect_property_wait(log,*,socket=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    result=inspect_property_lifecycle(log,wait=True)
    readers=[x for x in lines if x.startswith(b"r800-property-wait-reader:")]
    expected=[b"r800-property-wait-reader: phase=timeout exit=93",
              b"r800-property-wait-reader: phase=change exit=94"]
    markers=[x for x in lines if x.startswith(b"r800-property-wait:")]
    if readers!=expected or len(markers)!=2:
        raise ValueError("Missing or invalid separate wait readers")
    update=re.fullmatch(rb"r800-property-wait: update-issued old=([0-9]{1,10}) new=([0-9]{1,10})",markers[0])
    final=re.fullmatch(rb"r800-property-wait: PASS timeout=1 changed=1 serial-before=([0-9]{1,10}) serial-after=([0-9]{1,10}) readers=2 labels=1 socket=absent",markers[1])
    if not update or not final or update.groups()!=final.groups():
        raise ValueError("Invalid property wait serial evidence")
    old,new=map(int,final.groups())
    previous=next(x for x in lines if x.startswith(b"r800-property-lifecycle: PASS "))
    order=[lines.index(x) for x in (previous,readers[0],markers[0],readers[1],markers[1])]
    if (old!=result["property_serial_after"] or old==new or max(old,new)>0xffffffff or
            order!=sorted(order) or any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:order[-1]])):
        raise ValueError("Invalid property wait order or serial")
    if not socket and any(x.startswith((b"r800-property-socket:",b"r800-property-protocol:")) for x in lines):
        raise ValueError("Unexpected later property experiment in wait-only boot")
    result.update(property_wait_verified=True,property_wait_timeout_verified=True,
                  property_wait_change_verified=True,property_wait_reader_count=2,
                  property_wait_serial_before=old,property_wait_serial_after=new)
    return result

def inspect_property_socket(log,*,protocol=False):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    result=inspect_property_wait(log,socket=True)
    expected=[b"r800-property-socket: listen=PASS mode=0666 uid=0 gid=0 label=property_socket reset=1",
              b"r800-property-socket: peer=PASS uid=2000 gid=2000 domain=shell child-exit=95",
              b"r800-property-socket: PASS connect=1 peercred=1 peersec=1 cleanup=1 property-unchanged=1 protocol=not-tested"]
    markers=[x for x in lines if x.startswith(b"r800-property-socket:")]
    previous=next(x for x in lines if x.startswith(b"r800-property-wait: PASS "))
    if (markers!=expected or not lines.index(previous)<lines.index(markers[0])<
            lines.index(markers[1])<lines.index(markers[2]) or
            any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(markers[2])])):
        raise ValueError("Invalid property socket transport evidence")
    if not protocol and any(x.startswith(b"r800-property-protocol:") for x in lines):
        raise ValueError("Unexpected protocol evidence in transport-only boot")
    result.update(property_socket_transport_verified=True,property_socket_peercred_verified=True,
                  property_socket_peersec_verified=True,property_socket_cleanup_verified=True,
                  property_socket_protocol_verified=False,property_service_ready_verified=False)
    return result

def inspect_property_protocol(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    result=inspect_property_socket(log,protocol=True)
    markers=[x for x in lines if x.startswith(b"r800-property-protocol:")]
    expected=[b"r800-property-protocol: phase=allow cmd=131073 status=0 child-exit=96",
              b"r800-property-protocol: phase=reject cmd=131073 status=20 child-exit=97"]
    if len(markers)!=3 or markers[:2]!=expected:
        raise ValueError("Missing or invalid bounded protocol fixture results")
    final=re.fullmatch(rb"r800-property-protocol: PASS version=2 serial-before=([0-9]{1,10}) serial-after=([0-9]{1,10}) reject-unchanged=1 cleanup=1 fixture=1",markers[2])
    if not final:
        raise ValueError("Invalid protocol final evidence")
    old,new=map(int,final.groups())
    previous=next(x for x in lines if x.startswith(b"r800-property-socket: PASS "))
    order=[lines.index(x) for x in [previous,*markers]]
    if (old!=result["property_wait_serial_after"] or old==new or max(old,new)>0xffffffff or
            order!=sorted(order) or any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:order[-1]])):
        raise ValueError("Invalid protocol order or serial")
    result.update(property_socket_protocol_verified=True,property_protocol_fixture_only=True,
                  property_protocol_version=2,property_protocol_reject_unchanged=True,
                  property_protocol_original_client_verified=True,
                  property_protocol_serial_before=old,property_protocol_serial_after=new,
                  property_service_ready_verified=False)
    return result

def experiment_init_transition(inventory,root,inputs,permissions,*,profile="property",sm_prerequisites=False,ueventd_creation=False,dev_root_label=False,property_input=None,property_create_mode="default",property_control=None,property_payload=None,property_writer_entry_control=None,property_area_control=None,property_lifecycle_control=None,property_wait_control=None,property_socket_control=None,property_protocol_control=None):
    result={"status":"REVIEW_REQUIRED","source_sha":inventory["source_sha"],
            "factory_sha256":inventory["factory_sha256"],"init_domain_entered":False,
            "policy_loaded":False,"enforcing_verified":False,"android_init_started":False,
            "service_manager_started":False,"device_contacted":False,
            "exynos9110_emulated":False,"safe_to_flash":False}
    writer_entry=property_writer_entry_control is not None
    writer_area=property_area_control is not None
    lifecycle=property_lifecycle_control is not None
    wait_requested=property_wait_control is not None
    socket_requested=property_socket_control is not None
    protocol_requested=property_protocol_control is not None
    result["property_protocol_requested"]=protocol_requested
    result["property_socket_protocol_verified"]=False
    result["property_socket_requested"]=socket_requested
    result["property_socket_transport_verified"]=False
    result["property_wait_requested"]=wait_requested
    result["property_wait_verified"]=False
    result["property_lifecycle_requested"]=lifecycle
    result["property_lifecycle_verified"]=False
    result["property_area_requested"]=writer_area
    result["kernel_profile"]=profile
    result["property_writer_entry_requested"]=writer_entry
    result["property_writer_entry_verified"]=False
    result["sm_prerequisites_requested"]=sm_prerequisites and not writer_entry
    result["ueventd_creation_requested"]=ueventd_creation and not writer_entry
    result["dev_root_label_requested"]=dev_root_label and not writer_entry
    try:
        if protocol_requested and not socket_requested:
            raise ValueError("Protocol fixture requires independent socket control")
        if socket_requested and not wait_requested:
            raise ValueError("Property socket requires independent wait control")
        if wait_requested and not lifecycle:
            raise ValueError("Property wait requires independent lifecycle control")
        if lifecycle and not writer_area:
            raise ValueError("Property lifecycle requires independent area control")
        if writer_area and not writer_entry:
            raise ValueError("Property area requires independent dynamic PID1 control")
        if writer_entry and property_payload is None:
            raise ValueError("Dynamic PID1 requires verified property payload")
        if dev_root_label and not ueventd_creation:
            raise ValueError("Device root label experiment requires ueventd")
        if ueventd_creation and not sm_prerequisites:
            raise ValueError("ueventd experiment requires ServiceManager prerequisites")
        if sm_prerequisites and profile not in ("compat-policy","compat-policy-block"):
            raise ValueError("ServiceManager prerequisites require compat-policy")
        if profile not in ("property","compat-policy","compat-policy-block"):
            raise ValueError("Unsupported transition kernel profile")
        if (profile=="compat-policy-block")!=(property_payload is not None):
            raise ValueError("Block profile reserved for verified property disk")
        raw=verified_blob(inventory,root)
        required=set(TRANSITION_ALLOW_CHECKS[:5])
        transition_rules={(x["source"],x["target"],x["class"],x["permission"])
                  for x in permissions["checks"] if x.get("unconditional_rule_observed") is True}
        if (permissions.get("status")!="ORIGINAL_INIT_POLICY_RULES_OBSERVED_ONLY"
                or permissions.get("source_sha")!=inventory["source_sha"]
                or permissions.get("factory_sha256")!=inventory["factory_sha256"]
                or permissions.get("policy_sha256")!=sha(raw) or not required<=transition_rules
                or not any(x.get("source")=="kernel" and x.get("executable")=="init_exec"
                           and x.get("target")=="init" and x.get("direct_transition_observed") is True
                           for x in permissions["transitions"])):
            raise ValueError("Matching original kernel-to-init rule evidence required")
        if ueventd_creation:
            missing=UEVENTD_REQUIRED_RULES-transition_rules
            result["missing_ueventd_rules"]=[list(row) for row in sorted(missing)]
            if missing:
                raise ValueError("Original policy does not confirm required ueventd rules")
        if dev_root_label:
            missing=DEV_ROOT_REQUIRED_RULES-transition_rules
            result["missing_dev_root_rules"]=[list(row) for row in sorted(missing)]
            if missing:
                raise ValueError("Original policy does not confirm required /dev root rules")
        contexts=verified_transition_contexts(inventory,root)
        if sm_prerequisites:
            data=(root/"original-plat-file-contexts").read_bytes()
            if sha(data)!=contexts["platform_file_contexts_sha256"]:
                raise ValueError("Platform file contexts changed")
            contexts["binder_context"]=exact_platform_rule(data,b"/dev/binder",
                b"u:object_r:binder_device:s0",b"-c")
            if dev_root_label:
                contexts["dev_root_context"]=original_dev_root_context(data)
        result.update(contexts)
        directory=profile+"-kernel"
        baseline=profile+"-baseline.json"
        if profile=="property":
            directory,baseline="policy-kernel","policy-baseline.json"
        kernel=inputs/directory/"arch/arm64/boot/Image"
        pin=verify_baseline(inputs/baseline,kernel)
        cfg_path=inputs/directory/"virt-config-evidence.json"
        if profile=="compat-policy-block":
            from r800_wear51_sm_disk_transport import verify_config as verify_block
            cfg=read_bounded_json(cfg_path)
            verify_block(cfg,pin)
        else:
            cfg=(verify_compat_policy_config(read_bounded_json(cfg_path),pin)
                 if profile=="compat-policy" else verify_config(cfg_path,pin))
        result["arm32_compat_configured"]=cfg.get("arm32_compat_configured") is True
        pid1=inputs/("policy-pid1-dev-root" if dev_root_label else
                     "policy-pid1-ueventd" if ueventd_creation else
                     "policy-pid1-sm-prereq" if sm_prerequisites else "policy-pid1-transition")
        if property_payload is not None:
            pid1=inputs/"policy-pid1-property-disk"
        extras={}
        if property_input is not None:
            import stat
            from r800_wear51_sm_labeled_image import resolve_labels
            if not dev_root_label:
                raise ValueError("Property storage requires labeled /dev experiment")
            property_report,property_file=property_input
            info=property_report["property_info"]
            if (info["status"]!="AOSP15_PROPERTY_INFO_SERIALIZED_ONLY" or
                    property_report["source_sha"]!=inventory["source_sha"] or
                    property_report["factory_sha256"]!=inventory["factory_sha256"] or
                    property_report["property_policy_preflight"]["policy_sha256"]!=sha(raw)):
                raise ValueError("Original property serializer/policy evidence mismatch")
            if property_file.is_symlink() or not property_file.is_file() or not 24<=property_file.stat().st_size<=4*1024*1024:
                raise ValueError("Invalid private property info file")
            blob=property_file.read_bytes()
            if len(blob)!=info["property_info_bytes"] or sha(blob)!=info["property_info_sha256"]:
                raise ValueError("Private property info identity mismatch")
            labels=resolve_labels(root/"original-plat-file-contexts",
                {"/dev/__properties__":stat.S_IFDIR,"/dev/__properties__/property_info":stat.S_IFREG},
                property_storage=True)
            result.update(property_info_sha256=sha(blob),property_storage_labels=labels,
                          property_area_initialized=False,property_service_ready_verified=False)
            if property_create_mode not in ("default","device"):
                raise ValueError("Unknown property creation mode")
            if property_create_mode=="device":
                from r800_wear51_property_intake import PROPERTY_DEVICE_FILE_RULES
                preflight=property_report["property_policy_preflight"]
                property_rules={(r["source"],r["target"],r["class"],r["permission"])
                          for r in preflight["rules"] if r.get("unconditional_rule_observed") is True}
                if not set(PROPERTY_DEVICE_FILE_RULES)<=property_rules:
                    raise ValueError("Original policy does not confirm device file creation/restore permissions")
                prior=property_control or {}
                if (prior.get("status")!="REVIEW_REQUIRED" or prior.get("property_storage_exit")!=31 or
                        prior.get("property_file_initial_context")!="u:object_r:properties_device:s0" or
                        prior.get("property_file_default_create_verified") is not True or
                        prior.get("enforcing_verified") is not True or
                        prior.get("source_sha")!=inventory["source_sha"] or
                        prior.get("policy_sha256")!=sha(raw) or prior.get("property_info_sha256")!=sha(blob)):
                    raise ValueError("Matching live default-create denial control required")
            elif property_control is not None:
                raise ValueError("Unexpected property creation control")
            result["property_file_create_mode"]=property_create_mode
            extras={"galwear-property-mode":labels["/dev/__properties__/property_info"].encode("ascii"),
                    "galwear-property-create-mode":property_create_mode.encode("ascii"),
                    "galwear-property-info":blob}
        if property_payload is not None:
            # Linkage alone does not require the privileged init domain.
            shell_rules={("init","init","process","setexec"),("init","shell","process","transition"),
                         ("init","shell_exec","file","execute"),("shell","shell_exec","file","entrypoint")}
            missing=shell_rules-transition_rules
            result["missing_property_guest_shell_rules"]=[list(row) for row in sorted(missing)]
            if missing:
                raise ValueError("Original init-to-shell transition rules not verified")
            result["property_guest_init_execute_no_trans_observed"]=("init","init_exec","file","execute_no_trans") in transition_rules
            from r800_wear51_property_runtime_payload import SIZE,WRITER_PATH
            from r800_wear51_sm_labeled_image import stream_sha256
            payload,image_path,prior_storage=property_payload
            if (property_input is None or property_create_mode!="device" or
                    payload.get("status")!="PRIVATE_WEAR51_PROPERTY_RUNTIME_EXT4_READBACK_ONLY" or
                    payload.get("source_sha")!=inventory["source_sha"] or payload.get("safe_to_flash") is not False or
                    payload.get("policy_sha256")!=sha(raw) or payload.get("property_info_sha256")!=sha(blob) or
                    payload.get("image_bytes")!=SIZE or
                    payload.get("diagnostic_domain")!="shell" or
                    payload.get("labels",{}).get("/system/bin/property-area-probe")!="u:object_r:shell_exec:s0" or
                    not all(payload.get(k) is True for k in ("xattr_readback_verified","payload_readback_verified","ownership_readback_verified")) or
                    prior_storage.get("status")!="VIRT_WEAR51_PROPERTY_STORAGE_ONLY" or
                    prior_storage.get("source_sha")!=inventory["source_sha"] or
                    prior_storage.get("enforcing_verified") is not True or
                    prior_storage.get("property_info_sha256")!=sha(blob) or prior_storage.get("policy_sha256")!=sha(raw)):
                raise ValueError("Same-head original storage and property payload evidence required")
            def verify_payload():
                if image_path.is_symlink() or not image_path.is_file() or image_path.resolve()!=image_path.absolute() or image_path.stat().st_size!=SIZE:
                    raise ValueError("Invalid private property payload")
                with image_path.open("rb") as stream:
                    if stream_sha256(stream)!=payload["image_sha256"]:
                        raise ValueError("Property payload changed")
            verify_payload()
            result.update(property_payload_sha256=payload["image_sha256"],property_probe_sha256=payload["probe_sha256"],
                          property_guest_linkage_verified=False,property_area_initialized=False)
            if writer_entry:
                early_rules={("kernel","tmpfs","chr_file","relabelfrom"),
                    ("kernel","null_device","chr_file","relabelto"),
                    ("kernel","random_device","chr_file","relabelto"),
                    ("init","null_device","chr_file","open"),
                    ("init","null_device","chr_file","read"),
                    ("init","null_device","chr_file","write"),
                    ("init","random_device","chr_file","open"),
                    ("init","random_device","chr_file","read")}
                result["missing_property_writer_early_rules"]=[list(x) for x in sorted(early_rules-transition_rules)]
                if not early_rules<=transition_rules:
                    raise ValueError("Original early null/random device rules not verified")
                prior=property_writer_entry_control
                if (prior.get("status")!="VIRT_WEAR51_ORIGINAL_BIONIC_GUEST_LINKAGE_ONLY" or
                    prior.get("source_sha")!=inventory["source_sha"] or prior.get("policy_sha256")!=sha(raw) or
                    prior.get("property_info_sha256")!=sha(blob) or
                    prior.get("property_payload_sha256")!=payload["image_sha256"] or
                    prior.get("property_probe_sha256")!=payload["probe_sha256"] or
                    not all(prior.get(k) is True for k in ("property_guest_linkage_verified","property_guest_negative_control_verified",
                        "property_writer_device_relabel_allowed","property_payload_hash_unchanged","enforcing_verified")) or
                    prior.get("property_area_initialized") is not False or
                    payload.get("writer_entry_label")!="u:object_r:init_exec:s0" or
                    payload.get("labels",{}).get(WRITER_PATH)!="u:object_r:init_exec:s0" or
                    payload.get("writer_entry_sha256")!=payload["probe_sha256"] or
                    payload.get("member_sha256",{}).get(WRITER_PATH)!=payload["probe_sha256"]):
                    raise ValueError("Same-head original linkage and device label controls required for dynamic PID1")
            if writer_area:
                prior=property_area_control
                if (prior.get("status")!="VIRT_WEAR51_ORIGINAL_BIONIC_DYNAMIC_PID1_ENTRY_ONLY" or
                    prior.get("source_sha")!=inventory["source_sha"] or prior.get("policy_sha256")!=sha(raw) or
                    prior.get("property_info_sha256")!=sha(blob) or prior.get("property_payload_sha256")!=payload["image_sha256"] or
                    prior.get("property_probe_sha256")!=payload["probe_sha256"] or
                    prior.get("property_area_initialized") is not False or
                    not all(prior.get(k) is True for k in ("property_writer_entry_verified","enforcing_verified",
                        "property_writer_early_device_open_verified","property_payload_hash_unchanged")) or
                    info.get("context_count")!=393 or len(blob)!=105468 or
                    info.get("probe_lookup")!={"name":"debug.galwear.property_probe","context":"u:object_r:debug_prop:s0","type":"string"}):
                    raise ValueError("Same-head dynamic PID1 and exact serialized property input required")
            if lifecycle:
                prior=property_lifecycle_control
                if (prior.get("status")!="VIRT_WEAR51_ORIGINAL_BIONIC_PROPERTY_AREA_ONLY" or
                    prior.get("source_sha")!=inventory["source_sha"] or prior.get("policy_sha256")!=sha(raw) or
                    prior.get("property_info_sha256")!=sha(blob) or prior.get("property_payload_sha256")!=payload["image_sha256"] or
                    prior.get("property_probe_sha256")!=payload["probe_sha256"] or prior.get("property_area_context_count")!=393 or
                    prior.get("property_service_ready_verified") is not False or
                    not all(prior.get(k) is True for k in ("property_area_initialized","property_area_labels_verified",
                        "property_area_probe_absent","property_area_serial_verified","enforcing_verified","property_payload_hash_unchanged"))):
                    raise ValueError("Same-head original initialized property area required")
            if wait_requested:
                prior=property_wait_control
                if (prior.get("status")!="VIRT_WEAR51_ORIGINAL_BIONIC_PROPERTY_LIFECYCLE_ONLY" or
                    prior.get("source_sha")!=inventory["source_sha"] or prior.get("policy_sha256")!=sha(raw) or
                    prior.get("property_info_sha256")!=sha(blob) or prior.get("property_payload_sha256")!=payload["image_sha256"] or
                    prior.get("property_probe_sha256")!=payload["probe_sha256"] or prior.get("property_reader_count")!=3 or
                    prior.get("property_service_ready_verified") is not False or
                    not all(prior.get(k) is True for k in ("property_lifecycle_verified","property_add_verified",
                        "property_update_verified","property_read_fresh_exec_verified","property_reader_absence_verified",
                        "property_area_labels_verified","enforcing_verified","property_payload_hash_unchanged"))):
                    raise ValueError("Same-head original property lifecycle required")
            if socket_requested:
                prior=property_socket_control
                if (prior.get("status")!="VIRT_WEAR51_ORIGINAL_BIONIC_PROPERTY_WAIT_ONLY" or
                    prior.get("source_sha")!=inventory["source_sha"] or prior.get("policy_sha256")!=sha(raw) or
                    prior.get("property_info_sha256")!=sha(blob) or prior.get("property_payload_sha256")!=payload["image_sha256"] or
                    prior.get("property_probe_sha256")!=payload["probe_sha256"] or
                    prior.get("property_service_ready_verified") is not False or
                    not all(prior.get(k) is True for k in ("property_wait_verified","property_wait_timeout_verified",
                        "property_wait_change_verified","property_area_labels_verified","enforcing_verified","property_payload_hash_unchanged"))):
                    raise ValueError("Same-head original property wait required")
                import stat
                from r800_wear51_sm_labeled_image import resolve_labels
                file_contexts=root/"original-plat-file-contexts"
                if sha(file_contexts.read_bytes())!=contexts["platform_file_contexts_sha256"]:
                    raise ValueError("Original socket file contexts changed")
                result["property_socket_labels"]=resolve_labels(file_contexts,
                    {"/dev/socket":stat.S_IFDIR,"/dev/socket/property_service":stat.S_IFSOCK},property_socket=True)
                preflight=property_report["property_policy_preflight"]
                observed={(r["source"],r["target"],r["class"],r["permission"]) for r in preflight["rules"]
                          if r.get("unconditional_rule_observed") is True}
                required_socket={("init","property_socket","sock_file","create"),
                                 ("shell","property_socket","sock_file","write"),
                                 ("shell","init","unix_stream_socket","connectto")}
                if not required_socket<=observed:
                    raise ValueError("Original property socket policy rules missing")
            if protocol_requested:
                prior=property_protocol_control
                if (prior.get("status")!="VIRT_WEAR51_PROPERTY_SOCKET_TRANSPORT_ONLY" or
                    prior.get("source_sha")!=inventory["source_sha"] or prior.get("policy_sha256")!=sha(raw) or
                    prior.get("property_info_sha256")!=sha(blob) or prior.get("property_payload_sha256")!=payload["image_sha256"] or
                    prior.get("property_probe_sha256")!=payload["probe_sha256"] or
                    prior.get("property_socket_protocol_verified") is not False or
                    prior.get("property_service_ready_verified") is not False or
                    not all(prior.get(k) is True for k in ("property_socket_transport_verified",
                        "property_socket_peercred_verified","property_socket_peersec_verified",
                        "property_socket_cleanup_verified","enforcing_verified","property_payload_hash_unchanged"))):
                    raise ValueError("Same-head original policy socket transport required")
                if ("shell","debug_prop","property_service","set") not in observed:
                    raise ValueError("Original shell debug_prop set rule missing; fixture not launched")
            extras["galwear-property-guest-mode"]=b"writer-protocol" if protocol_requested else b"writer-socket" if socket_requested else b"writer-wait" if wait_requested else b"writer-lifecycle" if lifecycle else b"writer-area" if writer_area else b"writer-entry" if writer_entry else b"linkage"
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",raw,extras)
        with tempfile.TemporaryDirectory(prefix="wear51-init-transition-",dir=root) as tmp:
            work=Path(tmp)
            image,cpio,log=work/"Image",work/"transition.cpio",work/"console.log"
            image.write_bytes(kernel_bytes(kernel))
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            if sha(kernel_bytes(image))!=pin:
                raise ValueError("Guest kernel changed")
            result.update(policy_sha256=sha(raw),generic_kernel_sha256=pin,
                          config_sha256=cfg["config_sha256"],init_sha256=init_sha,
                          archive_sha256=sha(archive),guest_launch_attempted=True)
            try:
                if property_payload is not None:
                    from r800_qemu_readonly_disks import command as disk_command
                    args=disk_command(image,cpio,[{"name":"property","path":image_path}])
                    args[args.index("-append")+1]+=" galwear.property_area=1"
                else:
                    args=command(image,cpio)
                if property_input is not None:
                    # Preserve bounded host timeout/log cap. Avoid dropping the
                    # final observation after an enforcing AVC audit message.
                    from r800_wear51_sm_disk_policy import original_command, STOCK_KMSG_OPTION
                    args=original_command(args)
                live=observe_boot(args,log)
                data=log.read_bytes()
                if property_input is not None:
                    cmdlines=[line for line in data.splitlines() if line.startswith(b"Kernel command line: ")]
                    if len(cmdlines)!=1 or cmdlines[0].split().count(STOCK_KMSG_OPTION.encode())!=1:
                        raise ValueError("Missing property diagnostic kmsg option")
                    result["property_guest_unthrottled_kmsg_verified"]=True
                markers=inspect_init_transition(data)
                if profile in ("compat-policy","compat-policy-block"):
                    if b"CPU features: detected: 32-bit EL0 Support" not in data:
                        raise ValueError("Missing guest ARM32 EL0 capability evidence")
                    markers["arm32_el0_log_observed"]=True
                if writer_entry:
                    markers.update(inspect_property_protocol(data) if protocol_requested else inspect_property_socket(data) if socket_requested else inspect_property_wait(data) if wait_requested else inspect_property_lifecycle(data) if lifecycle else inspect_property_writer_area(data) if writer_area else inspect_property_writer_entry(data))
                if sm_prerequisites and not writer_entry:
                    markers.update(inspect_sm_prerequisites(data))
                if ueventd_creation and not writer_entry:
                    markers.update(inspect_ueventd_creation(data,dev_root_label=dev_root_label))
                if dev_root_label and not writer_entry:
                    markers.update(inspect_dev_root_label(data))
                if property_input is not None and not writer_entry:
                    markers.update(inspect_property_storage(data,property_create_mode))
                if property_payload is not None:
                    if cmdlines[0].split().count(b"galwear.property_area=1")!=1:
                        raise ValueError("Missing isolated property guest token")
                    if not writer_entry:
                        markers.update(inspect_property_guest_linkage(data))
                        markers.update(inspect_property_writer_labels(data))
                        markers.update(inspect_property_writer_labels(data,device=True))
                    if not writer_entry and markers["property_writer_serial_retained_in_tmpfs"]:
                        # Accept this distinct negative observation only with
                        # matching original policy evidence, never as cleanup.
                        audit=property_report["property_policy_preflight"]
                        rule=("init","properties_serial","file","unlink")
                        rows=[r for r in audit["rules"] if
                              (r["source"],r["target"],r["class"],r["permission"])==rule]
                        if (len(rows)!=1 or rows[0].get("unconditional_rule_observed") is not False or
                                list(rule) not in audit["writer_label_missing_rules"]):
                            raise ValueError("Retained serial control lacks original unlink-denial audit")
            finally:
                if log.is_file() and log.stat().st_size<=MAX_LOG:
                    result["console_tail"]=log.read_bytes()[-8192:].decode("utf-8","replace")
            verify_archive(cpio,archive)
            checked_contexts=verified_transition_contexts(inventory,root)
            if sm_prerequisites:
                data=(root/"original-plat-file-contexts").read_bytes()
                if sha(data)!=checked_contexts["platform_file_contexts_sha256"]:
                    raise ValueError("Platform file contexts changed")
                checked_contexts["binder_context"]=exact_platform_rule(data,b"/dev/binder",
                    b"u:object_r:binder_device:s0",b"-c")
                if dev_root_label:
                    checked_contexts["dev_root_context"]=original_dev_root_context(data)
            if sha(kernel_bytes(image))!=pin or verified_blob(inventory,root)!=raw or checked_contexts!=contexts:
                raise ValueError("Guest inputs changed")
            status="VIRT_WEAR51_DIAGNOSTIC_INIT_DOMAIN_ONLY"
            if sm_prerequisites and not writer_entry:
                status=("VIRT_WEAR51_SM_KERNEL_PREREQUISITES_ONLY" if
                        markers["selinux_status_page_verified"] and markers["init_binder_version_verified"]
                        else "REVIEW_REQUIRED")
            if ueventd_creation and not writer_entry:
                status=("VIRT_WEAR51_UEVENTD_BINDER_PREREQUISITES_ONLY" if
                        markers["ueventd_diagnostic_creation_verified"] and
                        markers["selinux_status_page_verified"] and markers["init_binder_version_verified"]
                        else "REVIEW_REQUIRED")
            if dev_root_label and not writer_entry:
                status=("VIRT_WEAR51_LABELED_DEV_BINDER_PREREQUISITES_ONLY" if
                        markers["dev_root_label_verified"] and
                        markers["ueventd_diagnostic_creation_verified"] and
                        markers["selinux_status_page_verified"] and markers["init_binder_version_verified"]
                        else "REVIEW_REQUIRED")
            if property_input is not None:
                if property_file.read_bytes()!=blob:
                    raise ValueError("Private property info changed")
                if not writer_entry:
                    status=("VIRT_WEAR51_PROPERTY_STORAGE_ONLY" if
                            status=="VIRT_WEAR51_LABELED_DEV_BINDER_PREREQUISITES_ONLY" and
                            markers["property_storage_verified"] else "REVIEW_REQUIRED")
            if property_payload is not None:
                verify_payload()
                result["property_payload_hash_unchanged"]=True
                if writer_entry:
                    status=("VIRT_WEAR51_PROPERTY_PROTOCOL_FIXTURE_ONLY" if protocol_requested and markers["property_socket_protocol_verified"]
                            else "VIRT_WEAR51_PROPERTY_SOCKET_TRANSPORT_ONLY" if socket_requested and not protocol_requested and markers["property_socket_transport_verified"]
                            else "VIRT_WEAR51_ORIGINAL_BIONIC_PROPERTY_WAIT_ONLY" if wait_requested and not socket_requested and markers["property_wait_verified"]
                            else "VIRT_WEAR51_ORIGINAL_BIONIC_PROPERTY_LIFECYCLE_ONLY" if lifecycle and not wait_requested and markers["property_lifecycle_verified"]
                            else "VIRT_WEAR51_ORIGINAL_BIONIC_PROPERTY_AREA_ONLY" if writer_area and not lifecycle and markers["property_area_initialized"]
                            else "VIRT_WEAR51_ORIGINAL_BIONIC_DYNAMIC_PID1_ENTRY_ONLY" if not writer_area and markers["property_writer_entry_verified"]
                            else "REVIEW_REQUIRED")
                else:
                    status=("VIRT_WEAR51_ORIGINAL_BIONIC_GUEST_LINKAGE_ONLY" if
                            status=="VIRT_WEAR51_PROPERTY_STORAGE_ONLY" and markers["property_guest_linkage_verified"]
                            else "REVIEW_REQUIRED")
            result.update(live,**markers,status=status,policy_loaded=True,enforcing_verified=True)
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result

def inspect_label_marker(log):
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[line for line in lines if line.startswith(b"r800-wear51-label:")]
    load=b"r800-stock-policy: load=PASS enforce=1"
    if (markers!=[LABEL_MARKER] or lines.count(CONSOLE_MARKER)!=1 or
            lines.count(load)!=1 or not lines.index(CONSOLE_MARKER)<lines.index(LABEL_MARKER)<lines.index(load)):
        raise ValueError("Missing or invalid console relabel evidence")
    return {"console_relabel_verified":True}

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
                      rb'pid=1 comm="init" path="/dev/console" dev="(rootfs|devtmpfs)" .*'
                      rb'\bscontext=u:r:kernel:s0 tcontext=u:object_r:(rootfs|device|console_device):s0 '
                      rb'tclass=chr_file permissive=0$')
    matches=[m for line in after if (m:=denial.fullmatch(line))
             and (m[1],m[2]) in ((b"rootfs",b"rootfs"),(b"devtmpfs",b"device"),
                                  (b"devtmpfs",b"console_device"))]
    denied=bool(matches)
    result["kernel_console_denial_contexts"]=sorted({m[2].decode("ascii") for m in matches})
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

# Necessary (not sufficient) permissions for the next Android init experiment.
# sesearch expands matching type attributes; conditional rules never count.
SHELL_BINDER_REQUIRED=(
    ("init","init","process","setexec"),
    ("init","shell","process","transition"),
    ("init","shell_exec","file","execute"),
    ("shell","shell_exec","file","entrypoint"),
    ("shell","servicemanager","binder","call"),
    ("shell","binder_device","chr_file","open"),
    ("shell","binder_device","chr_file","read"),
    ("shell","binder_device","chr_file","write"),
    ("shell","binder_device","chr_file","ioctl"),
    ("shell","binder_device","chr_file","map"),
)

TRANSITION_ALLOW_CHECKS=(
    ("kernel","rootfs","file","relabelfrom"),
    ("kernel","init_exec","file","relabelto"),
    ("kernel","init_exec","file","execute"),
    ("kernel","init","process","transition"),
    ("init","init_exec","file","entrypoint"),
    ("kernel","device","chr_file","relabelfrom"),
    ("kernel","console_device","chr_file","relabelto"),
    ("init","device","chr_file","relabelfrom"),
    ("init","console_device","chr_file","relabelto"),
    ("init","console_device","chr_file","open"),
    ("init","console_device","chr_file","write"),
    ("init","kmsg_device","chr_file","write"),
    ("init","servicemanager_exec","file","execute"),
    ("init","servicemanager","process","transition"),
    ("servicemanager","servicemanager_exec","file","entrypoint"),
    ("servicemanager","selinuxfs","file","read"),
    ("servicemanager","binder_device","chr_file","open"),
    ("servicemanager","servicemanager","binder","set_context_mgr"),
    ("init","init","process","setexec"),
    ("init","ueventd","process","transition"),
    ("ueventd","init_exec","file","entrypoint"),
    ("ueventd","ueventd","process","setfscreate"),
    ("ueventd","binder_device","chr_file","create"),
    ("ueventd","binder_device","chr_file","getattr"),
    ("init","binder_device","chr_file","open"),
    ("init","binder_device","chr_file","ioctl"),
    ("init","tmpfs","dir","relabelfrom"),
    ("init","device","dir","relabelto"),
    ("ueventd","device","dir","search"),
    ("ueventd","device","dir","write"),
    ("ueventd","device","dir","add_name"),
    ("init","service_contexts_file","file","getattr"),
    ("servicemanager","service_contexts_file","file","getattr"),
    ("servicemanager","service_contexts_file","file","open"),
    ("servicemanager","service_contexts_file","file","read"),
    ("init","rootfs","file","relabelfrom"),
    ("init","servicemanager_exec","file","relabelto"),
    ("servicemanager","binder_device","chr_file","ioctl"),
    ("servicemanager","kmsg_device","chr_file","getattr"),
    ("servicemanager","kmsg_device","chr_file","open"),
    ("servicemanager","kmsg_device","chr_file","write"),
    ("ueventd","null_device","chr_file","create"),
    ("ueventd","null_device","chr_file","getattr"),
    ("init","null_device","chr_file","open"),
    ("servicemanager","null_device","chr_file","open"),
    ("servicemanager","null_device","chr_file","read"),
    ("servicemanager","null_device","chr_file","write"),
    ("ueventd","random_device","chr_file","create"),
    ("ueventd","random_device","chr_file","getattr"),
    ("servicemanager","random_device","chr_file","getattr"),
    ("servicemanager","random_device","chr_file","open"),
    ("servicemanager","random_device","chr_file","read"),
    ("servicemanager","servicemanager","binder","call"),
    ("servicemanager","servicemanager","binder","transfer"),
    ("servicemanager","binder_device","chr_file","map"),
)+tuple(rule for rule in SHELL_BINDER_REQUIRED if rule!=("init","init","process","setexec"))+(
    ("init","init_exec","file","execute_no_trans"),
)+tuple(("kernel",target,"chr_file",perm)
        for target,perm in (("tmpfs","relabelfrom"),("null_device","relabelto"),
                            ("random_device","relabelto"),("console_device","open"),
                            ("console_device","read"),("console_device","write"))
)+tuple(("init",target,"chr_file",perm)
        for target,perm in (("null_device","read"),("null_device","write"),
                            ("random_device","open"),("random_device","read"),
                            ("console_device","read")))

# Record both interpreter mapping permissions and direct execution separately.
# An absent unconditional allow is an observation, not a complete policy proof.
INIT_INTERPRETER_RULES=tuple((domain,target,"file",perm)
    for domain,target in (("kernel","system_linker_exec"),("init","system_linker_exec"),
                          ("init","system_bootstrap_lib_file"),("init","system_lib_file"))
    for perm in ("getattr","open","read","execute","map","execute_no_trans"))
TRANSITION_ALLOW_CHECKS+=INIT_INTERPRETER_RULES
# Distinguish the kernel's early device relabel capability from init's
# subsequent logging access. Do not require kernel getattr of kmsg.
STOCK_INIT_KMSG_RULES=tuple((domain,"kmsg_device","chr_file",perm)
    for domain in ("kernel","init")
    for perm in ("getattr","open","write","relabelto")
    if (domain,"kmsg_device","chr_file",perm) not in TRANSITION_ALLOW_CHECKS)
TRANSITION_ALLOW_CHECKS+=STOCK_INIT_KMSG_RULES

def unconditional_allow(lines,klass,permission):
    pattern=re.compile(r"allow\s+\w+\s+\w+:"+re.escape(klass)+r"\s+(\{[^}]+\}|\w+)\s*;")
    return [line.strip() for line in lines if (m:=pattern.fullmatch(line.strip()))
            and permission in m[1].strip("{} ").split()]

def unconditional_transition(lines,source,executable,target):
    expected="type_transition "+source+" "+executable+":process "+target+";"
    return [line.strip() for line in lines if " ".join(line.split())==expected]

def audit_init_permissions(inventory,root,tool=None):
    """Query original donor binary without loading, rebuilding or altering it."""
    report={"status":"REVIEW_REQUIRED","source_sha":inventory["source_sha"],
            "factory_sha256":inventory["factory_sha256"],
            "checks":[],"transitions":[],"runtime_transition_verified":False,
            "android_init_started":False,"service_manager_started":False,
            "safe_to_flash":False}
    try:
        raw=verified_blob(inventory,root)
        tool=Path(tool or shutil.which("sesearch") or "").resolve(strict=True)
        if not tool.is_file():
            raise ValueError("sesearch unavailable")
        tool_sha=digest(tool,64*1024**2)["sha256"]
        report.update(policy_sha256=sha(raw),sesearch_sha256=tool_sha)
        with tempfile.TemporaryDirectory(prefix="wear51-policy-query-",dir=root) as tmp:
            policy=Path(tmp)/"policy"
            policy.write_bytes(raw)

            def query(args):
                proc=subprocess.run([str(tool),*args,str(policy)],capture_output=True,
                                    text=True,timeout=30,check=True)
                if len(proc.stdout)>1024*1024:
                    raise ValueError("Policy query output exceeds bound")
                return proc.stdout.splitlines()

            for source,target,klass,perm in TRANSITION_ALLOW_CHECKS:
                lines=query(["--allow","-s",source,"-t",target,"-c",klass,"-p",perm])
                matches=unconditional_allow(lines,klass,perm)
                report["checks"].append({"source":source,"target":target,"class":klass,
                                         "permission":perm,"unconditional_rule_observed":bool(matches),
                                         "matching_rules":matches[:20]})
            for source,executable,target in (("kernel","init_exec","init"),
                                               ("init","servicemanager_exec","servicemanager")):
                lines=query(["-T","-s",source,"-t",executable,"-c","process"])
                matches=unconditional_transition(lines,source,executable,target)
                report["transitions"].append({"source":source,"executable":executable,
                                              "target":target,"direct_transition_observed":bool(matches),
                                              "matching_rules":matches[:20]})
            if policy.read_bytes()!=raw or verified_blob(inventory,root)!=raw or digest(tool,64*1024**2)["sha256"]!=tool_sha:
                raise ValueError("Policy query inputs changed")
        report["status"]="ORIGINAL_INIT_POLICY_RULES_OBSERVED_ONLY"
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        report["reason"]=str(exc)
    return report

def inspect_relabel_panic(log):
    """Preserve the exact relabel denial and subsequent PID1 fatal exit, not a PASS."""
    lines=log.replace(b"\r\n",b"\n").splitlines()
    startup=EXPECTED.rstrip(b"\n")
    if lines.count(startup)!=1 or lines.count(CONSOLE_MARKER)!=1:
        return {}
    if not any(b"Run /init as init process" in line for line in lines[:lines.index(startup)]):
        return {}
    if lines.index(startup)>=lines.index(CONSOLE_MARKER):
        return {}
    late=lines[lines.index(CONSOLE_MARKER)+1:]
    loads=[i for i,line in enumerate(late) if line.startswith(b"audit: type=1403 ")]
    if len(loads)!=1 or not late[loads[0]].endswith(b"lsm=selinux res=1"):
        return {}
    after=late[loads[0]+1:]
    pattern=re.compile(rb'^audit: type=1400 audit\([0-9]+\.[0-9]+:[0-9]+\): '
                       rb'avc:\s+denied\s+"?\s*\{\s*"?\s*relabelfrom\s*"?\s*\}\s*"?\s+for\s+"?\s*'
                       rb'pid=1 comm="init" name="console" dev="devtmpfs" ino=[0-9]+ '
                       rb'scontext=u:r:kernel:s0 tcontext=u:object_r:device:s0 '
                       rb'tclass=chr_file permissive=0$')
    denied=[i for i,line in enumerate(after) if pattern.fullmatch(line)]
    fatal=b"Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000900"
    if len(denied)!=1 or after.count(fatal)!=1 or denied[0]>=after.index(fatal):
        return {}
    if any(line.startswith((b"r800-stock-policy:",HEARTBEAT_PREFIX,b"r800-wear51-label:"))
           for line in late):
        return {}
    return {"kernel_policy_load_audit_observed":True,
            "devtmpfs_console_reopened_reported":True,
            "kernel_console_relabel_denied_observed":True,
            "pid1_relabel_failure_panic_observed":True}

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
    result["console_relabel_verified"]=False
    result["kernel_console_relabel_denied_observed"]=False
    result["pid1_relabel_failure_panic_observed"]=False
    try:
        if console_mode not in ("rootfs","devtmpfs","labeled-devtmpfs"):
            raise ValueError("Unknown console mode")
        raw=verified_blob(inventory,root)
        if console_mode=="labeled-devtmpfs":
            result.update(verified_console_context(inventory,root))
        kernel=inputs/"policy-kernel/arch/arm64/boot/Image"
        pin=verify_baseline(inputs/"policy-baseline.json",kernel)
        cfg=verify_config(inputs/"policy-kernel/virt-config-evidence.json",pin)
        pid1=inputs/{"rootfs":"policy-pid1","devtmpfs":"policy-pid1-devtmpfs",
                     "labeled-devtmpfs":"policy-pid1-labeled"}[console_mode]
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
            if console_mode=="labeled-devtmpfs":
                result.update(verified_console_context(inventory,root))
            if observation_error is not None:
                # A stalled output channel is not a successful live boot gate.
                # Preserve narrower kernel evidence only for this known failure.
                if str(observation_error)=="Live heartbeat stalled" and log.is_file() and log.stat().st_size<=MAX_LOG:
                    data=log.read_bytes()
                    result.update(inspect_kernel_policy_audit(data))
                    if console_mode!="rootfs":
                        try:
                            result.update(inspect_devtmpfs_console(data))
                        except ValueError:
                            pass
                if console_mode=="labeled-devtmpfs" and log.is_file() and log.stat().st_size<=MAX_LOG:
                    result.update(inspect_relabel_panic(log.read_bytes()))
                raise observation_error
            data=log.read_bytes()
            if console_mode!="rootfs":
                result.update(inspect_devtmpfs_console(data))
            result.update(inspect_kernel_policy_audit(data))
            if console_mode=="labeled-devtmpfs":
                result.update(inspect_label_marker(data))
            result.update(observed,**markers,status="VIRT_WEAR51_ORIGINAL_POLICY_LOAD_ONLY",
                          policy_loaded=True,enforcing_verified=True)
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
