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
