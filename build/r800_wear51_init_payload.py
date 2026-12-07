#!/usr/bin/env python3
"""Stage a private original init/bootstrap EXT4 payload; no execution or flash."""
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile

from r800_wear51_property_intake import INIT_PATH, INIT_LINKER, MAX_INIT, audit_init_linker_closure
from r800_framework_inventory import ext4_member
from r800_wear51_sm_labeled_image import (sha, stream_sha256, read_original_xattr,
    inspect_ext4_features, validate_path)

SIZE=64*1024**2
MAX_BYTES=48*1024**2
MAX_FILES=128
STUB="/system/lib/ld-android.so"
SHA=re.compile(r"[a-f0-9]{64}")
LIB=re.compile(r"/system/lib/(?:bootstrap/)?[A-Za-z0-9_.+~@-]+[.]so")


def manifest(observation):
    """Select only same-run verified providers, not every candidate in the graph."""
    graph=observation["recursive_dependencies"]["graph"]
    probe=observation["bootstrap_linker_probe"]
    controls=probe["omission_controls"]
    case=probe["case"]
    if (observation["status"]!="ORIGINAL_INIT_ELF_STATIC_ONLY" or
            probe["status"]!="ORIGINAL_INIT_BOOTSTRAP_LINKER_LIST_ONLY" or
            controls["status"]!="ORIGINAL_INIT_LINKER_OMISSION_CONTROLS_ONLY" or
            case["status"]!="MARKER_PASS" or case["exit_code"]!=0 or
            case["timeout"] is not False or case["output_capped"] is not False or
            probe["arguments"]!=[INIT_LINKER,"--list",INIT_PATH] or
            any(controls.get(k) is not True for k in (
                "unused_ld_android_file_omission_verified","missing_transitive_library_rejection_verified",
                "restored_linker_list_verified","staged_hashes_unchanged")) or
            any(controls.get(k) is not False for k in (
                "interpreter_symbol_binding_verified","android_init_started","property_service_ready_verified","safe_to_flash"))):
        raise ValueError("Verified original init linker omission controls required")
    paths=case["resolved_paths"]
    audit=audit_init_linker_closure(graph,paths)
    if (not audit["explicit_transitive_list_verified"] or
            audit!=probe["transitive_list_audit"] or STUB in paths or
            controls["restored"]["resolved_paths"]!=paths or
            controls["without_ld_android_file"]["resolved_paths"]!=paths):
        raise ValueError("Original linker provider evidence mismatch")
    selected={INIT_PATH,INIT_LINKER,*paths}
    if not 3<=len(selected)<=MAX_FILES:
        raise ValueError("Original init payload file count outside budget")
    rows={}
    total=0
    for path in sorted(selected):
        if path not in (INIT_PATH,INIT_LINKER) and not LIB.fullmatch(path):
            raise ValueError("Unexpected original init payload path")
        validate_path(path)
        row=graph["objects"][path]
        digest=row["sha256"]
        size=row["bytes"]
        if (row["abi"]!="arm" or not SHA.fullmatch(digest) or
                probe["staged_sha256"].get(path)!=digest or
                type(size) is not int or not 0<size<=MAX_INIT):
            raise ValueError("Original init payload identity mismatch: "+path)
        total+=size
        rows[path]={"sha256":digest,"bytes":size,
                    "mode":0o555 if path in (INIT_PATH,INIT_LINKER) else 0o444}
    if total>MAX_BYTES or observation["selected"]["sha256"]!=rows[INIT_PATH]["sha256"]:
        raise ValueError("Original init payload size or selected identity mismatch")
    return rows


def stage(tool,image,scratch,output,observation,source,pin,factory):
    """Read actual source inode labels and verify every generated disk member."""
    from r800_graphics_donor_binding import checkout_sha
    checkout_sha(source)
    if os.geteuid()==0 or not SHA.fullmatch(pin) or not SHA.fullmatch(factory):
        raise ValueError("Non-root staging and exact donor pins required")
    image,scratch,output=map(Path,(image,scratch,output))
    if image.is_symlink() or not image.is_file():
        raise ValueError("Expected private original system snapshot")
    with image.open("rb") as stream:
        if stream_sha256(stream)!=pin:
            raise ValueError("Original System snapshot digest mismatch")
    rows=manifest(observation)
    payload={}
    modes={}
    for path,row in rows.items():
        raw=ext4_member(tool,image,path,MAX_INIT,scratch)
        if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
            raise ValueError("Original init member changed: "+path)
        payload[path]=raw
        modes[path]=stat.S_IFREG|row["mode"]
        for parent in PurePosixPath(path).parents:
            if str(parent) in rows:
                raise ValueError("Original member collides with directory")
            modes[str(parent)]=stat.S_IFDIR|0o755
    labels={}
    raw_labels={}
    for path,mode in sorted(modes.items()):
        context,raw=read_original_xattr(tool,image,path,mode,scratch)
        labels[path]={"context":context,"xattr_sha256":sha(raw)}
        raw_labels[path]=raw
    if labels[INIT_PATH]["context"]!="u:object_r:init_exec:s0":
        raise ValueError("Original init executable label mismatch")
    tools={name:shutil.which(name) for name in ("mke2fs","debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()) or re.search(r'[\s"\\]',str(output)):
        raise ValueError("Required tools and safe private workspace required")
    output.mkdir(mode=0o700,exist_ok=False)
    disk=output/"init-bootstrap.ext4"
    with tempfile.TemporaryDirectory(prefix="stage-",dir=output) as temp:
        root=Path(temp)
        tree=root/"tree"
        tree.mkdir()
        for path,mode in sorted(modes.items(),key=lambda row:(row[0].count("/"),row[0])):
            target=tree/path.lstrip("/")
            if path in payload:
                target.write_bytes(payload[path])
            elif path!="/":
                target.mkdir()
            target.chmod(mode&0o777)
        with disk.open("xb") as out:
            out.truncate(SIZE)
        def call(name,*args):
            return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
        call("mke2fs","-q","-F","-t","ext4","-b","4096","-I","256","-m","0",
             "-O","none,extent,filetype,dir_index,ext_attr,sparse_super,large_file","-d",tree,disk)
        features=inspect_ext4_features(call("dumpe2fs","-h",disk).stdout.decode("ascii"))
        commands=[]
        for i,(path,raw) in enumerate(sorted(raw_labels.items())):
            label=root/f"label-{i}"
            label.write_bytes(raw)
            commands.extend((f"ea_set -f {label} {path} security.selinux",
                             f"set_inode_field {path} uid 0",f"set_inode_field {path} gid 0"))
        script=root/"labels.commands"
        script.write_text("\n".join(commands)+"\n")
        call("debugfs","-w","-f",script,disk)
        call("e2fsck","-f","-n",disk)
        for i,(path,raw) in enumerate(sorted(raw_labels.items())):
            back=root/f"back-{i}"
            call("debugfs","-R",f"ea_get -f {back} {path} security.selinux",disk)
            info=call("debugfs","-R",f"stat {path}",disk).stdout.decode("ascii")
            if (back.read_bytes()!=raw or not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info) or
                    not re.search(r"Mode:\s+0*"+format(modes[path]&0o777,"o")+r"(?:\s|$)",info)):
                raise ValueError("Original init disk metadata readback mismatch: "+path)
            if path in payload:
                member=root/f"member-{i}"
                call("debugfs","-R",f"dump {path} {member}",disk)
                if member.read_bytes()!=payload[path]:
                    raise ValueError("Original init disk member readback mismatch: "+path)
                member.unlink()
    disk.chmod(0o400)
    with disk.open("rb") as stream:
        digest=stream_sha256(stream)
    with image.open("rb") as stream:
        if stream_sha256(stream)!=pin:
            raise ValueError("Original System snapshot changed")
    if disk.stat().st_size!=SIZE:
        raise ValueError("Unexpected private disk size")
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_INIT_BOOTSTRAP_EXT4_READBACK_ONLY",
            "source_sha":source,"factory_sha256":factory,"system_sha256":pin,
            "image_sha256":digest,"image_bytes":SIZE,"ext4_features":features,
            "members":rows,"member_count":len(rows),"source_inode_labels":labels,
            "original_init_sha256":rows[INIT_PATH]["sha256"],"original_interpreter_sha256":rows[INIT_LINKER]["sha256"],
            "payload_readback_verified":True,"original_xattr_readback_verified":True,
            "ownership_readback_verified":True,"original_system_unchanged":True,
            "ld_android_stub_omitted":True,"synthetic_linker_config_included":False,
            "complete_android_rootfs":False,"guest_mounted":False,"android_init_started":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


def transport_manifest(report):
    """Bound the guest manifest to verified original ELF files."""
    rows=report["members"]
    if (report["status"]!="PRIVATE_ORIGINAL_INIT_BOOTSTRAP_EXT4_READBACK_ONLY" or
            report["image_bytes"]!=SIZE or report["member_count"]!=len(rows) or
            not 3<=len(rows)<=MAX_FILES or not {INIT_PATH,INIT_LINKER}<=set(rows) or STUB in rows or
            any(report.get(k) is not True for k in ("payload_readback_verified",
                "original_xattr_readback_verified","ownership_readback_verified","original_system_unchanged")) or
            any(report.get(k) is not False for k in ("guest_mounted","android_init_started",
                "property_service_ready_verified","safe_to_flash"))):
        raise ValueError("Verified original init image required")
    total=0
    lines=[]
    for path,row in sorted(rows.items()):
        if path not in (INIT_PATH,INIT_LINKER) and not LIB.fullmatch(path):
            raise ValueError("Unexpected transport member")
        validate_path(path)
        size=row["bytes"]
        mode=0o555 if path in (INIT_PATH,INIT_LINKER) else 0o444
        if (len(path)>159 or type(size) is not int or not 52<=size<=MAX_INIT or
                row["mode"]!=mode or not SHA.fullmatch(row["sha256"])):
            raise ValueError("Unexpected transport member metadata")
        total+=size
        lines.append(f"{path} {size} {mode:04o}\n")
    if total>MAX_BYTES or report["original_init_sha256"]!=rows[INIT_PATH]["sha256"] or \
            report["original_interpreter_sha256"]!=rows[INIT_LINKER]["sha256"]:
        raise ValueError("Original init transport identity mismatch")
    return "".join(lines).encode("ascii")


def inspect_transport(log,report,disks):
    from r800_qemu_readonly_disks import inspect_console
    from r800_qemu_user_init import HEARTBEAT_PREFIX
    result=inspect_console(log,disks)
    transport_manifest(report)
    rows=report["members"]
    lines=log.replace(b"\r\n",b"\n").splitlines()
    markers=[f"r800-init-disk: member={path} bytes={row['bytes']} mode={row['mode']:04o} arm32=1 read=1".encode()
             for path,row in sorted(rows.items())]
    total=sum(row["bytes"] for row in rows.values())
    markers.append(f"r800-init-disk: PASS count={len(rows)} bytes={total} noexec=1 policy=not-loaded init=not-started".encode())
    disk_end=b"r800-virt-disk: PASS count=1 policy=not-loaded android=not-started"
    if ([line for line in lines if line.startswith(b"r800-init-disk:")]!=markers or
            not lines.index(disk_end)<lines.index(markers[0]) or
            any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(markers[-1])])):
        raise ValueError("Incomplete or out-of-order original init transport evidence")
    return {**result,"guest_arm32_member_count":len(rows),"guest_member_bytes_read":total,
            "guest_all_member_headers_verified":True,"guest_member_metadata_verified":True,
            "mount_noexec_verified":True,"original_executable_launched":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


def experiment_transport(image,report,inputs,scratch,source):
    from r800_graphics_donor_binding import checkout_sha
    from r800_qemu_readonly_disks import command,disk_archive
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import observe_boot,kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_initramfs_spec import validate_init
    from r800_wear51_sm_disk_transport import verify_config
    result={"status":"REVIEW_REQUIRED","source_sha":source,"guest_mounted":False,
            "guest_selinux_labels_verified":False,"android_init_started":False,
            "property_service_ready_verified":False,"safe_to_flash":False}
    try:
        checkout_sha(source)
        manifest=transport_manifest(report)
        if report["source_sha"]!=source:
            raise ValueError("Original init payload must match current checkout")
        image,inputs,scratch=map(Path,(image,inputs,scratch))
        pin=report["image_sha256"]
        def verify_disk():
            if (not SHA.fullmatch(pin) or image.is_symlink() or not image.is_file() or
                    image.resolve()!=image.absolute() or image.stat().st_size!=SIZE):
                raise ValueError("Invalid private original init disk")
            with image.open("rb") as stream:
                if stream_sha256(stream)!=pin:
                    raise ValueError("Original init disk identity mismatch")
        verify_disk()
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        pid1=inputs/"init-disk-pid1"
        init=validate_init(pid1/"init")
        spec=read_bounded_json(pid1/"initramfs-evidence.json")
        if spec.get("status")!="NON_RELEASE_INITRAMFS_SPEC_ONLY" or spec.get("init")!=init:
            raise ValueError("Original init transport PID1 provenance mismatch")
        binary=(pid1/"init").read_bytes()
        if sha(binary)!=init["sha256"] or len(binary)>2*1024**2:
            raise ValueError("Diagnostic PID1 identity mismatch")
        disks=[{"name":"init_payload","path":image,"bytes":SIZE,"sha256":pin,"manifest_slot":"vda"}]
        archive=disk_archive(binary,disks,[("galwear-init-members.list",(0o100400,manifest,0,0))])
        with tempfile.TemporaryDirectory(prefix="wear51-init-transport-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"transport.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          init_sha256=init["sha256"],archive_sha256=sha(archive),guest_launch_attempted=True)
            try:
                live=observe_boot(command(kernel,cpio,disks),log)
                markers=inspect_transport(log.read_bytes(),report,disks)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk()
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or validate_init(pid1/"init")!=init:
                raise ValueError("Original init transport inputs changed")
            checkout_sha(source)
            result.update(live,**markers,status="VIRT_WEAR51_ORIGINAL_INIT_EXT4_TRANSPORT_ONLY",guest_mounted=True)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result


def policy_manifest(report):
    transport_manifest(report)
    rows=report["members"]
    labels=report["source_inode_labels"]
    expected=set(rows)
    for path in rows:
        expected.update(str(p) for p in PurePosixPath(path).parents)
    if set(labels)!=expected or len(labels)>257:
        raise ValueError("Incomplete original inode label inventory")
    lines=[]
    for path in sorted(expected-{"/"}):
        validate_path(path)
        row=rows.get(path,{"bytes":0,"mode":0o755})
        label=labels[path]
        context=label["context"]
        if (len(path)>159 or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or
                len(context)>95 or not SHA.fullmatch(label["xattr_sha256"])):
            raise ValueError("Invalid original inode label")
        lines.append(f"{path} {context} {row['bytes']} {row['mode']:04o}\n")
    if labels[INIT_PATH]["context"]!="u:object_r:init_exec:s0":
        raise ValueError("Original init label missing")
    raw="".join(lines).encode("ascii")
    if not 0<len(raw)<16384:
        raise ValueError("Policy manifest exceeds private argv budget")
    return raw


def inspect_policy_transport(log,report,*,linker_list=False):
    from r800_wear51_policy_boot import inspect_init_transition,TRANSITION_MARKERS
    from r800_qemu_user_init import HEARTBEAT_PREFIX,EXPECTED
    result=inspect_init_transition(log)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    manifest=policy_manifest(report).decode("ascii").splitlines()
    mount=b"r800-init-policy: mount=PASS block-ro=1 ext4-ro=1 nosuid=1 nodev=1 noexec=1 same-inode=1"
    if linker_list:
        mount=mount.replace(b"noexec=1",b"noexec=0")+b" backing-noexec=1"
    markers=[mount]
    for row in manifest:
        path,context,size,mode=row.split()
        markers.append(f"r800-init-policy: path={path} label=PASS bytes={size}".encode())
    total=sum(row["bytes"] for row in report["members"].values())
    markers.append(f"r800-init-policy: PASS labels={len(manifest)} files={report['member_count']} bytes={total} domain=init enforcing=1".encode())
    if ([line for line in lines if line.startswith(b"r800-init-policy:")]!=markers or
            not lines.index(EXPECTED.rstrip(b"\n"))<lines.index(mount)<lines.index(TRANSITION_MARKERS[0]) or
            not lines.index(TRANSITION_MARKERS[-1])<lines.index(markers[1]) or
            any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(markers[-1])])):
        raise ValueError("Incomplete or out-of-order original init enforcing access evidence")
    if (b"CPU features: detected: 32-bit EL0 Support" not in log or
            any(line.startswith((b"r800-property-protocol:",b"r800-init-disk:")) for line in lines)):
        raise ValueError("Unexpected original init policy guest evidence")
    return {**result,"policy_loaded":True,"enforcing_verified":True,
            "guest_selinux_labels_verified":True,"guest_canonical_label_count":len(manifest),
            "guest_member_count":report["member_count"],"guest_member_bytes_read":total,
            "canonical_system_same_inode_verified":True,"mount_noexec_verified":not linker_list,
            "original_executable_launched":False,"property_service_ready_verified":False,"safe_to_flash":False}



INIT_LIST_CONFIG=("dir.system = /system/bin\n[system]\n"
                  "namespace.default.isolated = true\n"
                  "namespace.default.search.paths = /system/lib/bootstrap:/system/lib\n"
                  "namespace.default.permitted.paths = /system/lib:/system/bin/bootstrap\n")


def inspect_guest_linker_list(log,report):
    from r800_qemu_user_init import HEARTBEAT_PREFIX
    result=inspect_policy_transport(log,report,linker_list=True)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    prefix=b"r800-init-linker: "
    events=[line for line in lines if line.startswith(prefix)]
    fork=prefix+b"fork=PASS mode=list-only"
    if len(events)<3 or events[0]!=fork:
        raise ValueError("Missing original guest linker child evidence")
    end=re.fullmatch(rb"r800-init-linker: exit=0 signal=0 bytes=([1-9][0-9]{0,4})",events[-1])
    if not end or int(end[1])>=16384:
        raise ValueError("Original guest linker did not exit successfully")
    access=[line for line in lines if line.startswith(b"r800-init-policy: PASS ")]
    if (len(access)!=1 or not lines.index(access[0])<lines.index(fork)<lines.index(events[-1]) or
            any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(events[-1])])):
        raise ValueError("Original guest linker evidence outside diagnostic window")
    providers={}
    vdso=0
    for line in events[1:-1]:
        if not line.startswith(prefix+b"output="):
            raise ValueError("Unexpected original guest linker marker")
        raw=line[len(prefix+b"output="):]
        if re.fullmatch(rb"linux-vdso[.]so[.]1 => \[vdso\] \(0x[0-9a-fA-F]+\)",raw):
            vdso+=1
            continue
        match=re.fullmatch(rb"([A-Za-z0-9_.+~@-]+[.]so) => (/system/lib/(?:bootstrap/)?[A-Za-z0-9_.+~@-]+[.]so) \(0x[0-9a-fA-F]+\)",raw)
        if not match:
            raise ValueError("Unexpected original guest linker output: "+raw.decode("ascii","replace"))
        name,path=(part.decode("ascii") for part in match.groups())
        if name!=PurePosixPath(path).name or name in providers or path in providers.values():
            raise ValueError("Ambiguous original guest linker provider")
        providers[name]=path
    expected=set(report["members"])-{INIT_PATH,INIT_LINKER}
    if set(providers.values())!=expected or vdso>1:
        raise ValueError("Original guest linker provider closure mismatch")
    return {**result,"original_executable_launched":True,"original_linker_list_verified":True,
            "guest_resolved_paths":sorted(providers.values()),"guest_provider_count":len(providers),
            "synthetic_linker_namespace":True,"namespace_resolution_verified":False,
            "symbol_resolution_verified":False,"original_init_main_executed":False,
            "backing_mount_noexec_verified":True,"canonical_exec_mount_verified":True,
            "android_init_started":False,"property_service_ready_verified":False,"safe_to_flash":False}


def inspect_guest_linker_denial(log,report):
    """Distinguish a real enforcing direct-exec rejection from a linker crash."""
    from r800_qemu_user_init import HEARTBEAT_PREFIX
    result=inspect_policy_transport(log,report,linker_list=True)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    prefix=b"r800-init-linker: "
    events=[line for line in lines if line.startswith(prefix)]
    expected=[prefix+b"fork=PASS mode=list-only",prefix+b"output=execve errno=13",
              prefix+b"exit=126 signal=0 bytes=16"]
    if events!=expected:
        raise ValueError("Unexpected direct linker denial markers")
    access=[line for line in lines if line.startswith(b"r800-init-policy: PASS ")]
    pattern=re.compile(rb'audit: type=1400 audit\([0-9]+\.[0-9]+:[0-9]+\): avc:\s+denied\s+"?\s*\{\s*"?\s*execute_no_trans\s*"?\s*\}\s*"?\s+for\s+"?\s*pid=([1-9][0-9]*) comm="galwear-diagnos" path="/system/bin/bootstrap/linker" dev="vda" ino=[1-9][0-9]* scontext=u:r:init:s0 tcontext=u:object_r:system_linker_exec:s0 tclass=file permissive=0')
    matches=[(i,m) for i,line in enumerate(lines) if (m:=pattern.fullmatch(line))]
    if (len(access)!=1 or len(matches)!=1 or int(matches[0][1][1])<=1 or
            not lines.index(access[0])<lines.index(events[0])<matches[0][0]<lines.index(events[1])<lines.index(events[2]) or
            any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(events[2])])):
        raise ValueError("Missing ordered enforcing execute_no_trans denial")
    return {**result,"original_executable_launched":False,"original_linker_list_verified":False,
            "direct_exec_denial_verified":True,"direct_exec_errno":13,"direct_exec_exit":126,
            "direct_exec_avc_permission":"execute_no_trans","direct_exec_avc_pid":int(matches[0][1][1]),
            "backing_mount_noexec_verified":True,"canonical_exec_mount_verified":True,
            "original_init_main_executed":False,"symbol_resolution_verified":False,
            "namespace_resolution_verified":False,"synthetic_linker_namespace":True,
            "android_init_started":False,"property_service_ready_verified":False,"safe_to_flash":False}


def pt_interp_preflight(report,observation,permissions,denial):
    """Read-only rule observations for a future direct PT_INTERP probe, not proof of exec."""
    transport_manifest(report)
    if (observation["pt_interp"]!=INIT_LINKER or
            observation["selected"]["sha256"]!=report["original_init_sha256"] or
            permissions["status"]!="ORIGINAL_INIT_POLICY_RULES_OBSERVED_ONLY" or
            permissions["source_sha"]!=report["source_sha"] or permissions["factory_sha256"]!=report["factory_sha256"] or
            denial["status"]!="VIRT_WEAR51_ORIGINAL_INIT_LINKER_DIRECT_EXEC_DENIAL_ONLY" or
            denial["source_sha"]!=report["source_sha"] or denial["image_sha256"]!=report["image_sha256"] or
            denial["policy_sha256"]!=permissions["policy_sha256"] or denial["direct_exec_denial_verified"] is not True):
        raise ValueError("Matching original init interpreter and denial evidence required")
    labels=report["source_inode_labels"]
    if labels[INIT_LINKER]["context"]!="u:object_r:system_linker_exec:s0":
        raise ValueError("Original interpreter label mismatch")
    from r800_wear51_policy_boot import INIT_INTERPRETER_RULES
    checks={}
    for row in permissions["checks"]:
        key=(row["source"],row["target"],row["class"],row["permission"])
        if key in INIT_INTERPRETER_RULES:
            if key in checks or type(row["unconditional_rule_observed"]) is not bool:
                raise ValueError("Ambiguous interpreter rule evidence")
            checks[key]=row["unconditional_rule_observed"]
    if set(checks)!=set(INIT_INTERPRETER_RULES):
        raise ValueError("Incomplete interpreter policy query")
    direct=("init","system_linker_exec","file","execute_no_trans")
    if checks[direct]:
        raise ValueError("Direct linker rule conflicts with observed denial")
    return {"status":"ORIGINAL_INIT_PT_INTERP_POLICY_PREFLIGHT_ONLY",
            "source_sha":report["source_sha"],"system_sha256":report["system_sha256"],
            "policy_sha256":permissions["policy_sha256"],"pt_interp":INIT_LINKER,
            "original_init_sha256":report["original_init_sha256"],
            "interpreter_sha256":report["original_interpreter_sha256"],
            "direct_exec_denial_verified":True,
            "rule_observations":[{"source":key[0],"target":key[1],"class":key[2],"permission":key[3],
                                  "unconditional_rule_observed":value} for key,value in sorted(checks.items())],
            "interpreter_mapping_runtime_verified":False,"original_init_main_executed":False,
            "android_init_started":False,"property_service_ready_verified":False,"safe_to_flash":False}



INTERP_PROBE="galwear-init-interp-probe"
INTERP_CONFIG=INIT_LIST_CONFIG.replace("dir.system = /system/bin","dir.system = /")
INTERP_MARKER=b"r800-init-interp: PASS pid=1 arm32=1 at-base=1 linker-map=1 libc-map=1 domain=init enforcing=1"


def inspect_interp_binary(raw):
    from r800_android_linker_audit import inspect
    from r800_wear51_sm_system import elf_interpreter
    if not 0<len(raw)<=1024*1024:
        raise ValueError("PT_INTERP diagnostic exceeds bound")
    info=inspect(raw)
    if (info["abi"]!="arm" or info["elf_type"]!="ET_DYN" or not info["has_dynamic"] or
            elf_interpreter(raw)!=INIT_LINKER or "libc.so" not in info["needed"] or
            not set(info["needed"])<={"libc.so","libdl.so","libm.so"}):
        raise ValueError("Unexpected ARM32 bootstrap diagnostic ELF")
    return {"abi":"arm","pt_interp":INIT_LINKER,"needed":info["needed"],"bytes":len(raw),"sha256":sha(raw)}


def compile_interp_probe(ndk,output,source):
    from r800_graphics_donor_binding import checkout_sha
    import json
    checkout_sha(source)
    ndk,output=map(Path,(ndk,output))
    if not re.search(r"^Pkg.Revision\s*=\s*27\.2\.12479018\s*$",(ndk/"source.properties").read_text(),re.M):
        raise ValueError("Pinned NDK r27c required")
    cc=ndk/"toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi28-clang"
    driver=Path(__file__).resolve().parents[1]/"src/android/wear51-init-interp-probe.c"
    output.mkdir(mode=0o700,exist_ok=False)
    target=output/INTERP_PROBE
    subprocess.run([str(cc),"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fPIE","-pie",
                    "-Wl,--no-undefined","-Wl,--dynamic-linker="+INIT_LINKER,str(driver),"-o",str(target)],
                   check=True,timeout=60)
    result={"status":"WEAR51_BOOTSTRAP_INTERP_DIAGNOSTIC_COMPILED_ONLY","source_sha":source,
            "source_file_sha256":sha(driver.read_bytes()),"elf":inspect_interp_binary(target.read_bytes()),
            "diagnostic_executed":False,"android_init_started":False,"safe_to_flash":False}
    checkout_sha(source)
    (output/"compile.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    return result


def inspect_guest_interp(log,report):
    from r800_qemu_user_init import HEARTBEAT_PREFIX
    from r800_wear51_policy_boot import TRANSITION_MARKERS
    result=inspect_policy_transport(log,report,linker_list=True)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    prefix=b"r800-init-interp: "
    events=[line for line in lines if line.startswith(prefix)]
    expected=[prefix+b"devices=PASS null=1 urandom=1",
              prefix+b"devices=verified null=1 urandom=1",
              prefix+b"sigchld=PASS signalfd=1 epoll=1 reap=1 arm32=1 enforcing=1",INTERP_MARKER]
    access=[line for line in lines if line.startswith(b"r800-init-policy: PASS ")]
    mount=b"r800-init-policy: mount=PASS block-ro=1 ext4-ro=1 nosuid=1 nodev=1 noexec=0 same-inode=1 backing-noexec=1"
    if (events!=expected or len(access)!=1 or lines.count(mount)!=1 or
            any(lines.count(x)!=1 for x in TRANSITION_MARKERS) or
            not lines.index(mount)<lines.index(events[0])<lines.index(TRANSITION_MARKERS[0])<
                lines.index(TRANSITION_MARKERS[-1])<lines.index(events[1])<lines.index(access[0])<lines.index(events[2])<lines.index(events[-1]) or
            any(line.startswith(HEARTBEAT_PREFIX) for line in lines[:lines.index(events[-1])]) or
            any(line.startswith(b"r800-init-linker:") for line in lines)):
        raise ValueError("Incomplete original bootstrap PT_INTERP PID1 evidence")
    return {**result,"diagnostic_arm32_exec_verified":True,"diagnostic_pid1_verified":True,
            "original_interpreter_mapping_verified":True,
            "original_bootstrap_libc_mapping_verified":True,"auxv_at_base_verified":True,
            "arm32_signalfd_epoll_sigchld_verified":True,
            "synthetic_linker_namespace":True,"namespace_resolution_verified":False,
            "full_init_symbol_resolution_verified":False,"backing_mount_noexec_verified":True,
            "canonical_exec_mount_verified":True,"original_init_main_executed":False,
            "android_init_started":False,"property_service_ready_verified":False,"safe_to_flash":False}


def experiment_policy_transport(image,report,transport,inventory,policy_root,inputs,scratch,source,*,linker_control=None,interp_control=None):
    from r800_graphics_donor_binding import checkout_sha
    from r800_wear51_policy_boot import verified_blob
    from r800_qemu_selinux_transition import make_archive
    from r800_qemu_readonly_disks import command
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import observe_boot,kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_wear51_sm_disk_transport import verify_config
    from r800_wear51_sm_disk_policy import original_command
    result={"status":"REVIEW_REQUIRED","source_sha":source,"policy_loaded":False,
            "enforcing_verified":False,"guest_selinux_labels_verified":False,
            "android_init_started":False,"property_service_ready_verified":False,"safe_to_flash":False}
    try:
        checkout_sha(source)
        manifest=policy_manifest(report)
        if (report["source_sha"]!=source or inventory["source_sha"]!=source or
                inventory["factory_sha256"]!=report["factory_sha256"] or
                transport["source_sha"]!=source or transport["image_sha256"]!=report["image_sha256"] or
                transport["status"]!="VIRT_WEAR51_ORIGINAL_INIT_EXT4_TRANSPORT_ONLY" or
                transport["disk_hash_unchanged"] is not True or transport["mount_noexec_verified"] is not True or
                transport["guest_arm32_member_count"]!=report["member_count"] or
                transport["android_init_started"] is not False):
            raise ValueError("Same-head original noexec transport and policy inputs required")
        image,policy_root,inputs,scratch=map(Path,(image,policy_root,inputs,scratch))
        pin=report["image_sha256"]
        def verify_disk():
            if (not SHA.fullmatch(pin) or image.is_symlink() or not image.is_file() or
                    image.resolve()!=image.absolute() or image.stat().st_size!=SIZE):
                raise ValueError("Invalid private original init disk")
            with image.open("rb") as stream:
                if stream_sha256(stream)!=pin:
                    raise ValueError("Original init disk identity mismatch")
        verify_disk()
        # The partition intake deletes private-cil before this experiment.
        # Consume only its retained private, read-only policy copy; verified_blob
        # binds the exact binary to the original partition identity evidence.
        policy_path=policy_root/"original-policy"
        if (policy_root.is_symlink() or not policy_root.is_dir() or
                policy_root.stat().st_mode & 0o077 or policy_path.is_symlink() or
                not policy_path.is_file() or policy_path.stat().st_mode & 0o222):
            raise ValueError("Missing retained private read-only original policy")
        policy=verified_blob(inventory,policy_root)
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        if transport["kernel_sha256"]!=kpin or transport["config_sha256"]!=cfg["config_sha256"]:
            raise ValueError("Noexec transport used different kernel")
        extras={"galwear-init-policy.list":manifest}
        if interp_control is not None and linker_control is None:
            raise ValueError("Original enforcing access control required for PT_INTERP")
        if linker_control is not None:
            if (linker_control["status"]!="VIRT_WEAR51_ORIGINAL_INIT_EXT4_ENFORCING_ACCESS_ONLY" or
                    linker_control["source_sha"]!=source or linker_control["image_sha256"]!=pin or
                    linker_control["policy_sha256"]!=sha(policy) or linker_control["kernel_sha256"]!=kpin or
                    any(linker_control.get(k) is not True for k in ("enforcing_verified","init_domain_entered",
                        "mount_noexec_verified","disk_hash_unchanged","guest_selinux_labels_verified")) or
                    linker_control["android_init_started"] is not False):
                raise ValueError("Same-head original enforcing access control required")
            extras["linkerconfig/ld.config.txt"]=INIT_LIST_CONFIG.encode("ascii")
            result["synthetic_config_sha256"]=sha(extras["linkerconfig/ld.config.txt"])
        executable_contexts=()
        if interp_control is not None:
            preflight,denial,compiled,probe=interp_control
            if (preflight["status"]!="ORIGINAL_INIT_PT_INTERP_POLICY_PREFLIGHT_ONLY" or
                    denial["status"]!="VIRT_WEAR51_ORIGINAL_INIT_LINKER_DIRECT_EXEC_DENIAL_ONLY" or
                    any(x["source_sha"]!=source or x["policy_sha256"]!=sha(policy) for x in (preflight,denial)) or
                    preflight["interpreter_sha256"]!=report["original_interpreter_sha256"] or
                    preflight["original_init_sha256"]!=report["original_init_sha256"] or
                    denial["image_sha256"]!=pin or denial["direct_exec_denial_verified"] is not True or
                    preflight["pt_interp"]!=INIT_LINKER or
                    any(x["android_init_started"] is not False for x in (preflight,denial))):
                raise ValueError("Same-head original PT_INTERP preflight and denial required")
            from r800_wear51_policy_boot import INIT_INTERPRETER_RULES
            rules={(r["source"],r["target"],r["class"],r["permission"]):r["unconditional_rule_observed"]
                   for r in preflight["rule_observations"]}
            if set(rules)!=set(INIT_INTERPRETER_RULES) or any(
                    rules[k] is not True for k in INIT_INTERPRETER_RULES if k[-1]!="execute_no_trans"):
                raise ValueError("Original interpreter mapping rule observations incomplete")
            probe=Path(probe)
            driver=Path(__file__).resolve().parents[1]/"src/android/wear51-init-interp-probe.c"
            if probe.is_symlink() or not probe.is_file() or not 0<probe.stat().st_size<=1024*1024:
                raise ValueError("Missing compiled PT_INTERP diagnostic")
            raw=probe.read_bytes()
            if (compiled["status"]!="WEAR51_BOOTSTRAP_INTERP_DIAGNOSTIC_COMPILED_ONLY" or
                    compiled["source_sha"]!=source or compiled["source_file_sha256"]!=sha(driver.read_bytes()) or
                    compiled["elf"]!=inspect_interp_binary(raw) or compiled["diagnostic_executed"] is not False):
                raise ValueError("PT_INTERP diagnostic compile provenance mismatch")
            extras[INTERP_PROBE]=raw
            extras["linkerconfig/ld.config.txt"]=INTERP_CONFIG.encode("ascii")
            executable_contexts=(INTERP_PROBE,)
            result.update(probe_sha256=sha(raw),synthetic_config_sha256=sha(extras["linkerconfig/ld.config.txt"]))
        pid1=inputs/("policy-pid1-init-interp" if interp_control is not None else
                     "policy-pid1-init-linker" if linker_control is not None else "policy-pid1-original-init")
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,extras,
                                      executable_contexts=executable_contexts)
        with tempfile.TemporaryDirectory(prefix="wear51-init-policy-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"policy.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          init_sha256=init_sha,archive_sha256=sha(archive),policy_sha256=sha(policy),
                          guest_launch_attempted=True)
            try:
                live=observe_boot(original_command(command(kernel,cpio,[{"name":"init_payload","path":image}])),log)
                markers=(inspect_guest_interp(log.read_bytes(),report) if interp_control is not None else
                         inspect_guest_linker_denial(log.read_bytes(),report) if linker_control is not None
                         else inspect_policy_transport(log.read_bytes(),report))
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk()
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or verified_blob(inventory,policy_root)!=policy:
                raise ValueError("Original init policy inputs changed")
            checkout_sha(source)
            result.update(live,**markers,status=("VIRT_WEAR51_BOOTSTRAP_PT_INTERP_DIAGNOSTIC_ONLY" if interp_control is not None else
                          "VIRT_WEAR51_ORIGINAL_INIT_LINKER_DIRECT_EXEC_DENIAL_ONLY" if linker_control is not None
                          else "VIRT_WEAR51_ORIGINAL_INIT_EXT4_ENFORCING_ACCESS_ONLY"))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result


STOCK_MOUNT=b"r800-stock-init: mount=PASS block-ro=1 ext4-ro=1 nodev=1 same-inode=1 backing-noexec=1 backing-nosuid=1 system-nosuid=0"
STOCK_PREPARED=b"r800-stock-init: prepared pid=1 target=/system/bin/init argument=second_stage"
STOCK_ENTRY=b"init: init second stage started!"
STOCK_TOKEN="galwear.stock_init_entry=1"


def stock_init_fatal(line):
    return (b"Kernel panic" in line or b"Attempted to kill init" in line or
            line.startswith((b"init: InitFatalReboot:",b"init: Failed to initialize property area")))


def inspect_stock_init_entry(log):
    """Only original second-stage entry; not a successful Android boot."""
    from r800_qemu_user_init import EXPECTED,HEARTBEAT_PREFIX
    lines=log.replace(b"\r\n",b"\n").splitlines()
    # QEMU console normally omits printk timestamps; allow a numeric prefix only.
    clean=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",line) for line in lines]
    startup=EXPECTED.rstrip(b"\n")
    transition=b"r800-wear51-transition: tmpfs-dev=ready"
    loads=[i for i,line in enumerate(clean) if line.startswith(b"audit: type=1403 ")]
    cmdlines=[line for line in clean if line.startswith(b"Kernel command line: ")]
    if (len(cmdlines)!=1 or cmdlines[0].split().count(STOCK_TOKEN.encode())!=1 or
            cmdlines[0].split().count(b"printk.devkmsg=on")!=1 or
            b"Machine model: linux,dummy-virt" not in clean or
            b"CPU features: detected: 32-bit EL0 Support" not in clean or
            any(clean.count(x)!=1 for x in (startup,STOCK_MOUNT,STOCK_PREPARED,transition,STOCK_ENTRY)) or
            [x for x in clean if x.startswith(b"r800-stock-init:")]!=[STOCK_MOUNT,STOCK_PREPARED] or
            len(loads)!=1 or not clean[loads[0]].endswith(b"lsm=selinux res=1") or
            not clean.index(startup)<clean.index(STOCK_MOUNT)<clean.index(STOCK_PREPARED)<
                clean.index(transition)<loads[0]<clean.index(STOCK_ENTRY) or
            any(x.startswith((HEARTBEAT_PREFIX,b"r800-init-interp:",b"r800-init-linker:",
                b"r800-wear51-transition: domain=",b"r800-wear51-transition: PASS")) for x in clean)):
        raise ValueError("Missing or mixed original second-stage entry evidence")
    i=clean.index(STOCK_ENTRY)
    if any(stock_init_fatal(x) for x in clean[:i]):
        raise ValueError("Guest failed before original init entry")
    return {"original_init_main_executed":True,"original_second_stage_entry_verified":True,
            "android_init_started":True,"original_policy_load_observed":True,
            "original_pid1_handoff_prepared":True,"stock_init_entry_log":STOCK_ENTRY.decode("ascii"),
            "post_entry_failure_observed":any(stock_init_fatal(x) for x in clean[i+1:]),
            "property_service_ready_verified":False,"android_framework_started_verified":False,
            "full_android_boot_verified":False,"safe_to_flash":False}


STOCK_PROPERTY_TOKEN="galwear.stock_property_inputs=1"
STOCK_PROPERTY_PROGRESS=re.compile(rb"init: Couldn't load property file '/system/build[.]prop': .+")
STOCK_PROPERTY_FAILURES=(b"init: Failed to initialize property area",
                         b"init: Failed to load serialized property info file",
                         b"init: Unable to serialize property contexts",
                         b"init: Unable to write serialized property infos to file")


ODM_MISSING=b"init: Could not read properties from '/odm_property_contexts': No such file or directory"


def stock_odm_absent(intake,inventory):
    """Only permit the optional missing ODM input when donor inventory proves absence."""
    if (intake["status"]!="ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY" or
            any(intake[k]!=inventory[k] for k in ("source_sha","factory_sha256"))):
        raise ValueError("Original property input provenance mismatch")
    partitions=[re.sub(r"_[ab]$","",name) for name in inventory["partitions"]]
    if len(set(partitions))!=len(partitions):
        raise ValueError("Ambiguous donor partition inventory")
    required={"system","system_ext","vendor","product"}
    if not required<=set(partitions):
        raise ValueError("Incomplete original property partition inventory")
    expected=required|({"odm"} if "odm" in partitions else set())
    if set(intake["property_contexts"])!=expected:
        raise ValueError("Original property context set differs from donor partitions")
    return "odm" not in partitions


def stock_property_inputs(intake,root,inventory):
    """Retain exactly the original split text, not a pre-generated property area."""
    from r800_wear51_property_intake import CONTEXT_NAMES,property_text
    if (intake["status"]!="ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY" or
            any(intake[k]!=inventory[k] for k in ("source_sha","factory_sha256"))):
        raise ValueError("Original property input provenance mismatch")
    stock_odm_absent(intake,inventory)
    rows=intake["property_contexts"]
    extras={}
    pins={}
    for part,row in sorted(rows.items()):
        name=CONTEXT_NAMES[part]
        path=Path(root)/name
        if (path.is_symlink() or not path.is_file() or path.stat().st_mode&0o222 or
                not 0<path.stat().st_size==row["bytes"]<=4*1024*1024):
            raise ValueError("Missing or invalid retained property context: "+part)
        raw=path.read_bytes()
        if sha(raw)!=row["sha256"] or property_text(raw)!=row["text"]:
            raise ValueError("Retained original property context changed: "+part)
        extras[name]=raw
        pins[name]=sha(raw)
    if sum(map(len,extras.values()))>8*1024*1024:
        raise ValueError("Property context budget exceeded")
    return extras,pins


def inspect_stock_property_progress(log,*,odm_absent=False):
    result=inspect_stock_init_entry(log)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    clean=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",line) for line in lines]
    cmd=[line for line in clean if line.startswith(b"Kernel command line: ")]
    if len(cmd)!=1 or cmd[0].split().count(STOCK_PROPERTY_TOKEN.encode())!=1:
        raise ValueError("Missing stock property experiment token")
    entry=clean.index(STOCK_ENTRY)
    progress=[i for i in range(entry+1,len(clean)) if STOCK_PROPERTY_PROGRESS.fullmatch(clean[i])]
    if len(progress)!=1:
        raise ValueError("Original property loading progress not established: missing or duplicate checkpoint")
    checkpoint=progress[0]
    optional=[i for i in range(entry+1,len(clean)) if clean[i]==ODM_MISSING]
    if optional and (odm_absent is not True or len(optional)!=1 or optional[0]>=checkpoint):
        raise ValueError("Unexpected missing ODM property context")
    failures=[line.decode("utf-8","replace") for i,line in enumerate(clean[entry+1:checkpoint],entry+1)
              if i not in optional and (line.startswith(STOCK_PROPERTY_FAILURES) or
                 line.startswith(b"init: Could not read properties from '/") or
                 line.startswith(b"init: Could not read line from '/") or stock_init_fatal(line))]
    if failures or any(line.startswith(STOCK_PROPERTY_FAILURES) for line in clean[checkpoint+1:]):
        raise ValueError("Original property loading progress not established: "+"; ".join(failures)[:1500])
    # The checkpoint is historical evidence even if the guest immediately
    # fails at the following stage. Preserve that failure separately.
    after=clean[checkpoint+1:]
    blockers=[line.decode("utf-8","replace") for line in after if
              stock_init_fatal(line) or line.startswith(b"init: mount(") and b"failed." in line]
    apex_missing=any(re.fullmatch(rb'init: mount\("tmpfs", "/apex", .*failed[.]: No such file or directory',line)
                     for line in after)
    # In AOSP15, PropertyInit checks area_init and LoadDefaultPath before
    # PropertyLoadBootDefaults attempts system/build.prop. The stock log
    # therefore proves that checkpoint, not a complete property protocol.
    return {**result,"original_property_boot_defaults_checkpoint_verified":True,
            "original_property_area_init_returned":True,
            "property_area_contents_verified":False,
            "property_service_ready_verified":False,
            "property_context_guest_byte_identity_verified":False,
            "stock_property_progress_log":clean[checkpoint].decode("utf-8","replace"),
            "donor_odm_partition_absent":odm_absent is True,
            "optional_odm_context_missing_observed":bool(optional),
            "post_property_checkpoint_failure_observed":any(stock_init_fatal(line) for line in after),
            "post_property_checkpoint_blockers":blockers[:12],
            "apex_mountpoint_missing_observed":apex_missing,
            "original_build_prop_loaded_verified":False}


def observe_stock_init_entry(args,log,*,property_mode=False,odm_absent=False):
    """Stop at the chosen original log checkpoint or bounded failure."""
    import time
    from r800_qemu_system_init import MAX_LOG
    if args.count("-nic")!=1 or args[args.index("-nic")+1]!="none" or args.count("-blockdev")!=1:
        raise ValueError("Stock init observation requires isolated single-disk VM")
    deadline=time.monotonic()+25
    observed=False
    with log.open("wb") as stream:
        proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
        try:
            while True:
                if log.stat().st_size>MAX_LOG:
                    raise ValueError("Stock init console exceeded bound")
                raw=log.read_bytes().replace(b"\r\n",b"\n")
                # Require a full line, not a substring or truncated marker.
                complete=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",line)
                          for line in raw.split(b"\n")[:-1]]
                observed=any(STOCK_PROPERTY_PROGRESS.fullmatch(line) for line in complete) if property_mode else STOCK_ENTRY in complete
                fatal=property_mode and any(line.startswith(STOCK_PROPERTY_FAILURES) or
                    b"Attempted to kill init" in line for line in complete)
                if observed or fatal or proc.poll() is not None or time.monotonic()>=deadline:
                    break
                time.sleep(0.02)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if log.stat().st_size>MAX_LOG:
                stream.truncate(MAX_LOG)
                raise ValueError("Stock init console exceeded bound; truncated")
    result=(inspect_stock_property_progress(log.read_bytes(),odm_absent=odm_absent)
            if property_mode else inspect_stock_init_entry(log.read_bytes()))
    if not observed:
        raise ValueError("Original entry not observed by live monitor")
    return {**result,"host_stopped_vm_after_entry_observation":True,
            "guest_shutdown_graceful_verified":False,"heartbeat_required":False}


def experiment_stock_init_entry(image,report,inventory,policy_root,inputs,scratch,source,control,*,property_control=None):
    from r800_graphics_donor_binding import checkout_sha
    from r800_wear51_policy_boot import verified_blob,verified_transition_contexts
    from r800_qemu_selinux_transition import make_archive
    from r800_qemu_readonly_disks import command
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_wear51_sm_disk_transport import verify_config
    from r800_wear51_sm_disk_policy import original_command
    result={"status":"REVIEW_REQUIRED","source_sha":source,"original_init_main_executed":False,
            "android_init_started":False,"property_service_ready_verified":False,
            "full_android_boot_verified":False,"device_contacted":False,
            "exynos9110_emulated":False,"safe_to_flash":False}
    try:
        checkout_sha(source)
        manifest=policy_manifest(report)
        image,policy_root,inputs,scratch=map(Path,(image,policy_root,inputs,scratch))
        pin=report["image_sha256"]
        if (report["source_sha"]!=source or inventory["source_sha"]!=source or
                inventory["factory_sha256"]!=report["factory_sha256"] or
                control["status"]!="VIRT_WEAR51_BOOTSTRAP_PT_INTERP_DIAGNOSTIC_ONLY" or
                control["source_sha"]!=source or control["image_sha256"]!=pin or
                any(control.get(k) is not True for k in ("diagnostic_pid1_verified","enforcing_verified",
                    "original_interpreter_mapping_verified","original_bootstrap_libc_mapping_verified",
                    "auxv_at_base_verified","disk_hash_unchanged","guest_selinux_labels_verified")) or
                control["original_init_main_executed"] is not False or
                control["canonical_system_same_inode_verified"] is not True or
                control["guest_canonical_label_count"]!=len(report["source_inode_labels"])-1 or
                control["guest_member_count"]!=report["member_count"] or
                report["source_inode_labels"][INIT_PATH]["context"]!="u:object_r:init_exec:s0"):
            raise ValueError("Matching original bootstrap diagnostic control required")
        def verify_disk():
            if (not SHA.fullmatch(pin) or image.is_symlink() or not image.is_file() or
                    image.resolve()!=image.absolute() or image.stat().st_size!=SIZE):
                raise ValueError("Invalid private original init disk")
            with image.open("rb") as stream:
                if stream_sha256(stream)!=pin:
                    raise ValueError("Original init disk identity mismatch")
        verify_disk()
        policy=verified_blob(inventory,policy_root)
        verified_transition_contexts(inventory,policy_root)
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        if control["policy_sha256"]!=sha(policy) or control["kernel_sha256"]!=kpin or \
                control["config_sha256"]!=cfg["config_sha256"]:
            raise ValueError("Bootstrap control used different policy or kernel")
        pid1=inputs/"policy-pid1-stock-init"
        extras={"galwear-init-policy.list":manifest,"linkerconfig/ld.config.txt":INIT_LIST_CONFIG.encode("ascii")}
        odm_absent=False
        if property_control is not None:
            prior,intake=property_control
            if (prior["status"]!="VIRT_WEAR51_ORIGINAL_INIT_SECOND_STAGE_ENTRY_ONLY" or
                    prior["source_sha"]!=source or prior["image_sha256"]!=pin or
                    prior["policy_sha256"]!=sha(policy) or prior["kernel_sha256"]!=kpin or
                    prior["original_init_sha256"]!=report["original_init_sha256"] or
                    prior["original_second_stage_entry_verified"] is not True or
                    prior["disk_hash_unchanged"] is not True):
                raise ValueError("Same-head original second-stage entry control required")
            odm_absent=stock_odm_absent(intake,inventory)
            context_extras,pins=stock_property_inputs(intake,policy_root,inventory)
            extras.update(context_extras)
            result.update(original_property_context_sha256=pins,
                          original_property_context_count=len(pins),
                          original_property_context_archive_verified=True,
                          property_context_layout="root-ramdisk-fallback",
                          prebuilt_property_area_injected=False)
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,extras)
        with tempfile.TemporaryDirectory(prefix="wear51-stock-init-entry-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"stock-entry.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            args=original_command(command(kernel,cpio,[{"name":"init_payload","path":image}]))
            args[args.index("-append")+1]+=" "+STOCK_TOKEN
            if property_control is not None:
                args[args.index("-append")+1]+=" "+STOCK_PROPERTY_TOKEN
            result.update(image_sha256=pin,kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          init_sha256=init_sha,archive_sha256=sha(archive),policy_sha256=sha(policy),
                          original_init_sha256=report["original_init_sha256"],
                          original_interpreter_sha256=report["original_interpreter_sha256"],
                          synthetic_config_sha256=sha(extras["linkerconfig/ld.config.txt"]),
                          synthetic_linker_namespace=True,guest_launch_attempted=True,
                          first_stage_original_verified=False,stock_selinux_setup_verified=False,
                          prior_same_image_init_label_verified=True,
                          kernel_kmsg_label_readback_requested=False,
                          stock_init_kmsg_label_readback_verified=False)
            try:
                observed=observe_stock_init_entry(args,log,property_mode=property_control is not None,
                                                  odm_absent=odm_absent)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk()
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or verified_blob(inventory,policy_root)!=policy:
                raise ValueError("Stock init entry inputs changed")
            checkout_sha(source)
            if property_control is not None:
                if stock_property_inputs(intake,policy_root,inventory)!=(context_extras,pins):
                    raise ValueError("Original property inputs changed during guest execution")
            result.update(observed,status=("VIRT_WEAR51_ORIGINAL_PROPERTY_BOOT_DEFAULTS_CHECKPOINT_ONLY"
                          if property_control is not None else "VIRT_WEAR51_ORIGINAL_INIT_SECOND_STAGE_ENTRY_ONLY"))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
