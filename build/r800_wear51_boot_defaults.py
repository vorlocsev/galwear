#!/usr/bin/env python3
"""Private read-only donor boot-default inputs and APEX mountpoint provenance."""
import os
from pathlib import Path
import re
import stat

from r800_wear51_sm_labeled_image import sha, read_original_xattr
from r800_graphics_donor_binding import checkout_sha

REQUIRED={"system","vendor","product","system_ext"}
ALLOWED=REQUIRED|{"odm"}
PIN=re.compile(r"[0-9a-f]{64}")
LIMIT=1024*1024


def partition_base(partition):
    base=re.sub(r"_[ab]$","",partition)
    if base not in ALLOWED:
        raise ValueError("Unexpected boot-default partition")
    return base


def select_member(partition,members):
    """Do not guess precedence when original paths have conflicting contents."""
    base=partition_base(partition)
    canonical=f"/{base}/build.prop"
    if not set(members)<={"/build.prop",canonical}:
        raise ValueError("Unexpected original build.prop member path")
    if not members:
        if base in ("system","vendor"):
            raise ValueError("Missing mandatory original build.prop: "+base)
        return None
    for row in members.values():
        if (type(row["bytes"]) is not int or not 0<row["bytes"]<=LIMIT or
                not PIN.fullmatch(row["sha256"])):
            raise ValueError("Invalid original build.prop identity")
    if len({(r["bytes"],r["sha256"]) for r in members.values()})!=1:
        raise ValueError("Ambiguous original build.prop candidates: "+base)
    preferred=canonical if base=="system" else "/build.prop"
    return preferred if preferred in members else next(iter(members))


def private_write(root,name,raw):
    target=Path(root)/name
    if not re.fullmatch(r"[a-z_]+[.](?:prop|xattr)",name):
        raise ValueError("Unexpected staged boot-default filename")
    with target.open("xb") as out:
        out.write(raw)
    target.chmod(0o400)
    if target.read_bytes()!=raw:
        raise ValueError("Boot-default readback differs")
    return target


def stage_partition_defaults(tool,image,scratch,root,partition,pin,source,members,payload):
    """Called while the pinned original partition snapshot still exists."""
    checkout_sha(source)
    base=partition_base(partition)
    root=Path(root)
    if (os.geteuid()==0 or root.is_symlink() or not root.is_dir() or
            root.stat().st_mode&0o077 or not PIN.fullmatch(pin) or set(payload)!=set(members)):
        raise ValueError("Private non-root boot-default staging required")
    path=select_member(partition,members)
    result={"partition":partition,"image_sha256":pin,"source_sha":source,
            "canonical_path":f"/{base}/build.prop","source_candidates":sorted(members),
            "build_prop_present":path is not None,"source_path":path}
    if path is not None:
        for candidate,raw in payload.items():
            row=members[candidate]
            if len(raw)!=row["bytes"] or sha(raw)!=row["sha256"] or b"\0" in raw:
                raise ValueError("Original build.prop bytes differ from inventory")
            raw.decode("utf-8")
        raw=payload[path]
        context,xattr=read_original_xattr(tool,image,path,stat.S_IFREG,scratch)
        private_write(root,base+".prop",raw)
        private_write(root,base+".xattr",xattr)
        result.update(bytes=len(raw),sha256=sha(raw),context=context,xattr_sha256=sha(xattr))
    if base!="system" and path is not None:
        context,xattr=read_original_xattr(tool,image,"/",stat.S_IFDIR,scratch)
        private_write(root,base+"_root.xattr",xattr)
        result["partition_root"]={"context":context,"xattr_sha256":sha(xattr),"source_path":"/"}
    if base=="system":
        context,xattr=read_original_xattr(tool,image,"/apex",stat.S_IFDIR,scratch)
        private_write(root,"apex.xattr",xattr)
        result["apex_mountpoint"]={"source_path":"/apex","context":context,"xattr_sha256":sha(xattr),
                                    "source_directory_observed":True,"guest_mounted":False}
    checkout_sha(source)
    return result


def read_private(root,name,digest,size=None,limit=LIMIT):
    p=Path(root)/name
    if (p.is_symlink() or not p.is_file() or p.stat().st_mode&0o222 or
            not 0<p.stat().st_size<=limit or not PIN.fullmatch(digest)):
        raise ValueError("Missing or invalid private boot-default input: "+name)
    raw=p.read_bytes()
    if sha(raw)!=digest or (size is not None and len(raw)!=size):
        raise ValueError("Private boot-default input changed: "+name)
    return raw


def verify_boot_defaults(report,root,source,factory,control):
    checkout_sha(source)
    root=Path(root)
    if (root.is_symlink() or not root.is_dir() or root.stat().st_mode&0o077 or
            report["source_sha"]!=source or report["factory_sha256"]!=factory or not PIN.fullmatch(factory) or
            control["source_sha"]!=source or
            control["status"]!="VIRT_WEAR51_ORIGINAL_PROPERTY_BOOT_DEFAULTS_CHECKPOINT_ONLY" or
            control["original_property_area_init_returned"] is not True or
            control["disk_hash_unchanged"] is not True or
            control["original_build_prop_loaded_verified"] is not False):
        raise ValueError("Same-head original property checkpoint required")
    rows={}
    files=set()
    apex=None
    for part,identity in sorted(report["partitions"].items()):
        base=partition_base(part)
        if base in rows:
            raise ValueError("Duplicate original boot-default partition")
        row=identity["boot_defaults_staging"]
        selected=select_member(part,identity["property_members"])
        if (identity["source_sha"]!=source or row["source_sha"]!=source or row["partition"]!=part or
                row["image_sha256"]!=identity["image_sha256"] or
                row["source_path"]!=selected or row["canonical_path"]!=f"/{base}/build.prop" or
                row["source_candidates"]!=sorted(identity["property_members"]) or
                row["build_prop_present"] is not (selected is not None)):
            raise ValueError("Original boot-default staging mismatch")
        if selected is not None:
            expected=identity["property_members"][selected]
            if row["sha256"]!=expected["sha256"] or row["bytes"]!=expected["bytes"]:
                raise ValueError("Boot-default member identity mismatch")
            read_private(root,base+".prop",row["sha256"],row["bytes"])
            xattr=read_private(root,base+".xattr",row["xattr_sha256"],limit=256)
            if xattr.rstrip(b"\0").decode("ascii")!=row["context"] or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]):
                raise ValueError("Original build.prop context mismatch")
            files.update((base+".prop",base+".xattr"))
            if base!="system":
                parent=row["partition_root"]
                raw=read_private(root,base+"_root.xattr",parent["xattr_sha256"],limit=256)
                if (parent["source_path"]!="/" or raw.rstrip(b"\0").decode("ascii")!=parent["context"] or
                        not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",parent["context"])):
                    raise ValueError("Original partition root label mismatch")
                files.add(base+"_root.xattr")
        if base=="system":
            apex=row["apex_mountpoint"]
            if (identity["image_sha256"]!=control.get("system_sha256",identity["image_sha256"]) or
                    apex["source_path"]!="/apex" or apex["source_directory_observed"] is not True or
                    apex["guest_mounted"] is not False):
                raise ValueError("Original APEX directory evidence mismatch")
            raw=read_private(root,"apex.xattr",apex["xattr_sha256"],limit=256)
            if raw.rstrip(b"\0").decode("ascii")!=apex["context"] or not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",apex["context"]):
                raise ValueError("Original APEX mountpoint label mismatch")
            files.add("apex.xattr")
        rows[base]=row
    if not REQUIRED<=set(rows)<=ALLOWED or apex is None or {p.name for p in root.iterdir()}!=files:
        raise ValueError("Incomplete or unexpected private boot-default input inventory")
    checkout_sha(source)
    return {"status":"PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY",
            "source_sha":source,"factory_sha256":factory,"bootstrap_image_sha256":control["image_sha256"],
            "partitions":rows,"build_prop_count":sum(r["build_prop_present"] for r in rows.values()),
            "private_readback_verified":True,"original_apex_mountpoint":apex,
            "original_build_prop_loaded_verified":False,"apex_mounted":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


def defaults_entries(inputs):
    """Fixed paths only; do not populate absent partitions with invented files."""
    if (inputs["status"]!="PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY" or
            inputs["private_readback_verified"] is not True):
        raise ValueError("Original boot-default inputs required")
    entries={"/apex":{**inputs["original_apex_mountpoint"],"bytes":0,"mode":0o755,
                      "private_xattr":"apex.xattr"}}
    for base,row in sorted(inputs["partitions"].items()):
        if base not in ALLOWED or row["canonical_path"]!=f"/{base}/build.prop":
            raise ValueError("Unexpected boot-default target path")
        if not row["build_prop_present"]:
            continue
        if base not in ("system","vendor"):
            raise ValueError("Additional partition needs explicit mount plan: "+base)
        entries[row["canonical_path"]]={**row,"mode":0o444,"private_file":base+".prop",
                                         "private_xattr":base+".xattr"}
        if base!="system":
            entries["/"+base]={**row["partition_root"],"bytes":0,"mode":0o755,
                                "private_xattr":base+"_root.xattr"}
    if set(entries)!={"/apex","/system/build.prop","/vendor","/vendor/build.prop"}:
        raise ValueError("Unexpected donor boot-default mount plan")
    for row in entries.values():
        if not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",row["context"]) or not PIN.fullmatch(row["xattr_sha256"]):
            raise ValueError("Invalid added inode context")
    return entries


def verify_disk_pin(image,pin,size):
    from r800_wear51_sm_labeled_image import stream_sha256
    image=Path(image)
    if (not PIN.fullmatch(pin) or image.is_symlink() or not image.is_file() or
            image.stat().st_mode&0o222 or image.stat().st_size!=size):
        raise ValueError("Invalid private boot-default disk")
    with image.open("rb") as stream:
        if stream_sha256(stream)!=pin:
            raise ValueError("Private boot-default disk identity mismatch")


def rc_alias_command(path,row,link):
    """Only the fixed original BoringSSL alias is admitted, including literal dots."""
    from r800_wear51_boot_script import BORINGSSL_ALIAS,BORINGSSL_TARGET_NAME
    expected=BORINGSSL_TARGET_NAME.encode("ascii")
    if (path!=BORINGSSL_ALIAS or row.get("symlink_target")!=BORINGSSL_TARGET_NAME or
            row.get("mode")!=0o777 or row.get("bytes")!=len(expected) or
            row.get("sha256")!=sha(expected) or link!=expected):
        raise ValueError("Invalid relative RC alias")
    return f"symlink {BORINGSSL_ALIAS} {BORINGSSL_TARGET_NAME}"


def boringssl_regular_entry(entries):
    """Exact original target bytes at the alias pathname; a derived inode, not stock."""
    from r800_wear51_boot_script import BORINGSSL_ALIAS,BORINGSSL_TARGET,BORINGSSL_TARGET_NAME
    alias,target=entries[BORINGSSL_ALIAS],entries[BORINGSSL_TARGET]
    if (alias["symlink_target"]!=BORINGSSL_TARGET_NAME or alias["bytes"]!=29 or
            alias["sha256"]!=sha(BORINGSSL_TARGET_NAME.encode("ascii")) or alias["mode"]!=0o777 or
            target["bytes"]!=392 or target["mode"]!=0o444 or "symlink_target" in target or
            alias["context"]!=target["context"] or alias["xattr_sha256"]!=target["xattr_sha256"]):
        raise ValueError("Unexpected original BoringSSL alias/target pair")
    return dict(target)


def verify_boringssl_regular_delta(original,variant):
    """Only the fixed alias inode may differ in the declared payload inventory."""
    from r800_wear51_boot_script import BORINGSSL_ALIAS,BORINGSSL_TARGET,BORINGSSL_TARGET_NAME
    if (original["status"]!="PRIVATE_ORIGINAL_INIT_ZYGOTE32_RC_EXT4_READBACK_ONLY" or
            variant["status"]!="PRIVATE_DERIVED_BORINGSSL_REGULAR_RC_EXT4_READBACK_ONLY" or
            any(original[k]!=variant[k] for k in ("source_sha","factory_sha256","base_image_sha256",
                "image_bytes","added_paths","source_inode_labels")) or
            original["image_sha256"]==variant["image_sha256"] or
            not PIN.fullmatch(variant["image_sha256"]) or
            original["symlinks"]!={BORINGSSL_ALIAS:{"target":BORINGSSL_TARGET_NAME,
                "target_sha256":sha(BORINGSSL_TARGET_NAME.encode("ascii")),"bytes":29,"mode":0o777}} or
            variant["symlinks"]!={} or BORINGSSL_ALIAS in original["members"] or
            original["members"][BORINGSSL_TARGET]["bytes"]!=392 or
            original["members"][BORINGSSL_TARGET]["mode"]!=0o444 or
            variant["members"]!={**original["members"],BORINGSSL_ALIAS:original["members"][BORINGSSL_TARGET]} or
            any(variant.get(k) is not True for k in ("all_original_members_readback_verified",
                "base_image_unchanged","boringssl_regular_copy_readback_verified")) or
            any(variant.get(k) is not False for k in ("original_rc_symlink_disk_readback_verified",
                "android_init_started","import_closure_verified","safe_to_flash")) or
            variant["boringssl_regular_source_image_sha256"]!=original["image_sha256"]):
        raise ValueError("Derived regular RC differs from exact one-path inventory delta")
    return True


def stage_defaults_disk(base_image,bootstrap,inputs,root,output,source,*,boot_script=None,direct_imports=None,zygote_imports=None,boringssl_regular=None):
    """Clone the proven bootstrap disk; add only verified original inputs."""
    import shutil
    import subprocess
    import tempfile
    from r800_wear51_init_payload import SIZE,policy_manifest
    from r800_wear51_sm_labeled_image import stream_sha256,inspect_ext4_features
    checkout_sha(source)
    policy_manifest(bootstrap)
    entries=defaults_entries(inputs)
    script_entries={}
    script_root=None
    import_entries={}
    import_root=None
    zygote_entries={}
    zygote_roots={}
    if boringssl_regular is not None and zygote_imports is None:
        raise ValueError("Regular RC variant requires original Zygote32 inputs")
    if boot_script is not None:
        from r800_wear51_boot_script import boot_script_entries
        script_report,script_root=boot_script
        script_entries=boot_script_entries(script_report,script_root,bootstrap)
        if set(script_entries)&(set(entries)|set(bootstrap["source_inode_labels"])):
            raise ValueError("Boot script paths overlap existing payload")
        entries.update(script_entries)
    if direct_imports is not None:
        if boot_script is None:
            raise ValueError("Original main script required for direct imports")
        from r800_wear51_boot_script import direct_import_entries
        import_report,import_root=direct_imports
        import_entries=direct_import_entries(import_report,import_root,script_report,bootstrap)
        if set(import_entries)&(set(entries)|set(bootstrap["source_inode_labels"])):
            raise ValueError("Direct import overlaps existing payload")
        entries.update(import_entries)
    if zygote_imports is not None:
        if direct_imports is None:
            raise ValueError("Original direct imports required for Zygote32 extension")
        from r800_wear51_boot_script import zygote_disk_entries,ZYGOTE32_RC
        candidates,zygote_root,literals,alias_report,alias_root=zygote_imports
        zygote_args=(script_report,bootstrap,candidates,zygote_root,literals,inputs,root,alias_report,alias_root)
        zygote_entries=zygote_disk_entries(*zygote_args)
        if set(zygote_entries)&(set(entries)|set(bootstrap["source_inode_labels"])):
            raise ValueError("Zygote32 extension overlaps existing payload")
        zygote_roots={p:zygote_root if p==ZYGOTE32_RC else alias_root for p in zygote_entries}
        entries.update(zygote_entries)
        if boringssl_regular is not None:
            from r800_wear51_boot_script import BORINGSSL_ALIAS
            original_image,original_report=boringssl_regular
            verify_disk_pin(original_image,original_report["image_sha256"],SIZE)
            if original_report["source_sha"]!=source:
                raise ValueError("Same-head original RC disk required")
            entries[BORINGSSL_ALIAS]=boringssl_regular_entry(zygote_entries)
    if (os.geteuid()==0 or bootstrap["source_sha"]!=source or inputs["source_sha"]!=source or
            bootstrap["factory_sha256"]!=inputs["factory_sha256"] or
            bootstrap["image_sha256"]!=inputs["bootstrap_image_sha256"] or
            bootstrap["system_sha256"]!=inputs["partitions"]["system"]["image_sha256"]):
        raise ValueError("Boot-default inputs do not bind original bootstrap")
    verify_disk_pin(base_image,bootstrap["image_sha256"],SIZE)
    output=Path(output)
    if re.search(r'[\s"\\]',str(output)):
        raise ValueError("Unsafe private workspace")
    output.mkdir(mode=0o700,exist_ok=False)
    disk=output/"init-defaults.ext4"
    with disk.open("xb") as dst,Path(base_image).open("rb") as src:
        shutil.copyfileobj(src,dst,1024*1024)
    disk.chmod(0o400)
    verify_disk_pin(disk,bootstrap["image_sha256"],SIZE)
    disk.chmod(0o600)
    tools={name:shutil.which(name) for name in ("debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()):
        raise ValueError("Required EXT4 tools unavailable")
    def call(name,*args):
        return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
    with tempfile.TemporaryDirectory(prefix="defaults-stage-",dir=output) as temp:
        work=Path(temp)
        commands=[]
        for i,(path,row) in enumerate(sorted(entries.items(),key=lambda x:(x[0].count("/"),x[0]))):
            member_root=zygote_roots.get(path,import_root if path in import_entries else script_root if path in script_entries else root)
            raw=read_private(member_root,row["private_xattr"],row["xattr_sha256"],limit=256)
            if raw.rstrip(b"\0").decode("ascii")!=row["context"]:
                raise ValueError("Private label identity mismatch")
            label=work/f"label-{i}"
            label.write_bytes(raw)
            if "symlink_target" in row:
                link=read_private(member_root,row["private_file"],row["sha256"],row["bytes"],limit=512)
                commands.append(rc_alias_command(path,row,link))
            elif row["bytes"]:
                payload=work/f"file-{i}"
                payload.write_bytes(read_private(member_root,row["private_file"],row["sha256"],row["bytes"]))
                commands.append(f"write {payload} {path}")
            else:
                commands.append(f"mkdir {path}")
            mode=(stat.S_IFLNK if "symlink_target" in row else stat.S_IFREG if row["bytes"] else stat.S_IFDIR)|row["mode"]
            commands.extend((f"ea_set -f {label} {path} security.selinux",
                             f"set_inode_field {path} uid 0",f"set_inode_field {path} gid 0",
                             f"set_inode_field {path} mode 0{mode:o}"))
        script=work/"add.commands"
        script.write_text("\n".join(commands)+"\n")
        call("debugfs","-w","-f",script,disk)
        call("e2fsck","-f","-n",disk)
        features=inspect_ext4_features(call("dumpe2fs","-h",disk).stdout.decode("ascii"))
        if features!=bootstrap["ext4_features"]:
            raise ValueError("Derived disk feature contract changed")
        labels={**bootstrap["source_inode_labels"],**{k:{"context":v["context"],"xattr_sha256":v["xattr_sha256"]} for k,v in entries.items()}}
        members={**bootstrap["members"],**{k:{"sha256":v["sha256"],"bytes":v["bytes"],"mode":v["mode"]}
                 for k,v in entries.items() if v["bytes"] and "symlink_target" not in v}}
        symlinks={k:{"target":v["symlink_target"],"target_sha256":v["sha256"],
                     "bytes":v["bytes"],"mode":v["mode"]} for k,v in entries.items() if "symlink_target" in v}
        if len(labels)!=len(bootstrap["source_inode_labels"])+len(entries):
            raise ValueError("Added paths overlap original bootstrap")
        for i,(path,label) in enumerate(sorted(labels.items())):
            row=members.get(path)
            link=symlinks.get(path)
            mode=(link["mode"] if link else row["mode"] if row else 0o755)
            context,raw=read_original_xattr(tools["debugfs"],disk,path,
                            (stat.S_IFLNK if link else stat.S_IFREG if row else stat.S_IFDIR)|mode,work)
            info=call("debugfs","-R","stat "+path,disk).stdout.decode("ascii")
            if (context!=label["context"] or sha(raw)!=label["xattr_sha256"] or
                    not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info) or
                    not re.search(r"Mode:\s+0*"+format(mode,"o")+r"(?:\s|$)",info)):
                raise ValueError("Derived disk label or metadata mismatch: "+path)
            if link:
                from r800_wear51_boot_script import inspect_zygote_candidate_inode
                observed=inspect_zygote_candidate_inode(tools["debugfs"],disk,path)
                if (observed!={"status":"SYMLINK_NOT_FOLLOWED","bytes":link["bytes"],"target":link["target"]} or
                        sha(link["target"].encode("ascii"))!=link["target_sha256"]):
                    raise ValueError("Derived disk RC alias mismatch: "+path)
            elif row:
                member=work/f"member-{i}"
                call("debugfs","-R",f"dump {path} {member}",disk)
                if member.stat().st_size!=row["bytes"] or sha(member.read_bytes())!=row["sha256"]:
                    raise ValueError("Derived disk member mismatch: "+path)
                member.unlink()
    disk.chmod(0o400)
    with disk.open("rb") as stream:
        pin=stream_sha256(stream)
    verify_disk_pin(disk,pin,SIZE)
    verify_disk_pin(base_image,bootstrap["image_sha256"],SIZE)
    checkout_sha(source)
    if boot_script is not None and boot_script_entries(script_report,script_root,bootstrap)!=script_entries:
        raise ValueError("Original boot script inputs changed")
    if direct_imports is not None and direct_import_entries(import_report,import_root,script_report,bootstrap)!=import_entries:
        raise ValueError("Original direct imports changed")
    if zygote_imports is not None and zygote_disk_entries(*zygote_args)!=zygote_entries:
        raise ValueError("Original Zygote32 extension inputs changed")
    result={"status":("PRIVATE_DERIVED_BORINGSSL_REGULAR_RC_EXT4_READBACK_ONLY" if boringssl_regular is not None else
                      "PRIVATE_ORIGINAL_INIT_ZYGOTE32_RC_EXT4_READBACK_ONLY" if zygote_imports is not None else
                      "PRIVATE_ORIGINAL_INIT_DIRECT_IMPORTS_EXT4_READBACK_ONLY" if direct_imports is not None else
                      "PRIVATE_ORIGINAL_INIT_BOOT_SCRIPT_EXT4_READBACK_ONLY" if boot_script is not None else
                      "PRIVATE_ORIGINAL_INIT_BOOT_DEFAULTS_EXT4_READBACK_ONLY"),
            **({"original_zygote32_rc_disk_readback_verified":True,"original_rc_symlink_disk_readback_verified":boringssl_regular is None,
                "symlinks":symlinks,"guest_symlink_resolution_verified":False,"effective_property_values_verified":False,
                "root_environment_installed":False,"dynamic_imports_resolved":False}
                if zygote_imports is not None else {}),
            **({"original_direct_imports_disk_readback_verified":True,"import_closure_verified":False,
                "direct_import_sha256":{k:v["sha256"] for k,v in import_entries.items()}}
                if direct_imports is not None else {}),
            **({"original_boot_script_disk_readback_verified":True,"original_boot_script_parsed_verified":False,
                "boot_script_sha256":script_report["sha256"]} if boot_script is not None else {}),
            "source_sha":source,"factory_sha256":inputs["factory_sha256"],
            "base_image_sha256":bootstrap["image_sha256"],"image_sha256":pin,"image_bytes":SIZE,
            "members":members,"source_inode_labels":labels,"added_paths":sorted(entries),
            "base_image_unchanged":True,"all_original_members_readback_verified":True,
            "original_build_prop_loaded_verified":False,"apex_mounted":False,
            "android_init_started":False,"property_service_ready_verified":False,"safe_to_flash":False}
    if boringssl_regular is not None:
        result.update(boringssl_regular_copy_readback_verified=True,
                      boringssl_regular_source_image_sha256=original_report["image_sha256"])
        verify_boringssl_regular_delta(original_report,result)
        verify_disk_pin(original_image,original_report["image_sha256"],SIZE)
    return result


def defaults_manifest(bootstrap,derived):
    from r800_wear51_init_payload import policy_manifest
    policy_manifest(bootstrap)
    if (derived["status"]!="PRIVATE_ORIGINAL_INIT_BOOT_DEFAULTS_EXT4_READBACK_ONLY" or
            derived["base_image_sha256"]!=bootstrap["image_sha256"] or
            derived["source_sha"]!=bootstrap["source_sha"] or
            derived["factory_sha256"]!=bootstrap["factory_sha256"] or
            derived["base_image_unchanged"] is not True or
            derived["all_original_members_readback_verified"] is not True):
        raise ValueError("Invalid derived boot-default image evidence")
    members=derived["members"]
    labels=derived["source_inode_labels"]
    added={"/apex","/system/build.prop","/vendor","/vendor/build.prop"}
    if (set(labels)!=set(bootstrap["source_inode_labels"])|added or
            set(members)!=set(bootstrap["members"])|{"/system/build.prop","/vendor/build.prop"} or
            derived["added_paths"]!=sorted(added) or
            any(labels[k]!=v for k,v in bootstrap["source_inode_labels"].items()) or
            any(members[k]!=v for k,v in bootstrap["members"].items())):
        raise ValueError("Derived bootstrap closure mismatch")
    lines=[]
    for path in sorted(set(labels)-{"/"}):
        row=members.get(path,{"bytes":0,"mode":0o755})
        context=labels[path]["context"]
        if not re.fullmatch(r"u:object_r:[A-Za-z0-9_]+:s0",context) or not PIN.fullmatch(labels[path]["xattr_sha256"]):
            raise ValueError("Invalid derived manifest label")
        if path in added and path in members and (row["mode"]!=0o444 or not 0<row["bytes"]<=LIMIT or not PIN.fullmatch(row["sha256"])):
            raise ValueError("Invalid boot-default member")
        lines.append(f"{path} {context} {row['bytes']} {row['mode']:04o}\n")
    raw="".join(lines).encode("ascii")
    if len(raw)>=16384:
        raise ValueError("Derived manifest exceeds diagnostic budget")
    return raw


DEFAULTS_MOUNT=b"r800-init-defaults: mounts=PASS vendor-ro=1 apex-ro=1 noexec=1 same-inode=1"


def inspect_defaults_access(log,bootstrap,derived,*,boot_script=None,zygote_manifest=None,root_env=False):
    from r800_wear51_policy_boot import inspect_init_transition,TRANSITION_MARKERS
    from r800_qemu_user_init import EXPECTED,HEARTBEAT_PREFIX
    result=inspect_init_transition(log)
    lines=log.replace(b"\r\n",b"\n").splitlines()
    if zygote_manifest is not None:
        raw_manifest=zygote_manifest
    elif boot_script is None:
        raw_manifest=defaults_manifest(bootstrap,derived)
    else:
        from r800_wear51_boot_script import boot_script_manifest
        raw_manifest=boot_script_manifest(bootstrap,derived,*boot_script[:3])
    manifest=raw_manifest.decode("ascii").splitlines()
    mount=b"r800-init-policy: mount=PASS block-ro=1 ext4-ro=1 nosuid=1 nodev=1 noexec=1 same-inode=1"
    markers=[mount]+[f"r800-init-policy: path={p} label=PASS bytes={n}".encode()
                     for p,context,n,mode in map(str.split,manifest)]
    total=sum(x["bytes"] for x in derived["members"].values())
    markers.append(f"r800-init-policy: PASS labels={len(manifest)} files={len(derived['members'])} bytes={total} domain=init enforcing=1".encode())
    if ([x for x in lines if x.startswith(b"r800-init-policy:")]!=markers or
            [x for x in lines if x.startswith(b"r800-init-defaults:")]!=[DEFAULTS_MOUNT] or
            not lines.index(EXPECTED.rstrip(b"\n"))<lines.index(DEFAULTS_MOUNT)<lines.index(mount)<lines.index(TRANSITION_MARKERS[0]) or
            not lines.index(TRANSITION_MARKERS[-1])<lines.index(markers[1]) or
            any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(markers[-1])]) or
            any(x.startswith((b"r800-stock-init:",b"r800-init-interp:",b"r800-init-linker:")) for x in lines)):
        raise ValueError("Incomplete enforcing boot-default access evidence")
    if zygote_manifest is not None:
        verify_zygote_alias_marker(lines,markers[-1])
    if root_env:
        if zygote_manifest is None:
            raise ValueError("Root environment requires Zygote32 access")
        verify_root_env_marker(lines)
    return {**result,**({"guest_original_zygote32_rc_read_verified":True,
                         "guest_symlink_resolution_verified":True,"guest_rc_alias_label_verified":True,
                         "guest_rc_alias_target_same_inode_verified":True,"guest_sha256_recomputed":False,
                         "original_boot_script_parsed_verified":False,"root_environment_installed":root_env,
                         "dynamic_imports_resolved":False} if zygote_manifest is not None else {}),
            **({"guest_original_root_env_read_verified":True,"guest_root_env_label_verified":True,
                "guest_root_env_bytes":621,"guest_root_env_sha256_recomputed":False,
                "root_environment_actions_executed":False,"effective_root_import_verified":False}
               if root_env else {}),
            **({"guest_original_boot_script_read_verified":True,
                         "guest_original_boot_script_label_verified":True,
                         "guest_original_boot_script_parent_labels_verified":True,
                         "guest_original_boot_script_sha256_recomputed":False,
                         "original_boot_script_parsed_verified":False} if boot_script is not None else {}),
            "guest_boot_defaults_read_verified":True,"guest_apex_mountpoint_label_verified":True,
            "guest_apex_directory_bind_verified":True,"guest_all_members_read_verified":True,
            "guest_member_count":len(derived["members"]),"guest_label_count":len(manifest),
            "guest_bytes_read":total,"enforcing_verified":True,"mount_noexec_verified":True,
            "android_init_started":False,"original_build_prop_loaded_verified":False,
            "apex_tmpfs_mounted_by_init":False,"property_service_ready_verified":False,"safe_to_flash":False}


def verify_zygote_alias_marker(lines,regular_done):
    from r800_qemu_user_init import HEARTBEAT_PREFIX
    marker=b"r800-zygote-rc: alias=PASS same-inode=1 bytes=392 label=PASS enforcing=1"
    if ([x for x in lines if x.startswith(b"r800-zygote-rc:")]!=[marker] or
            lines.count(regular_done)!=1 or lines.index(marker)<=lines.index(regular_done) or
            any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(marker)])):
        raise ValueError("Incomplete original RC alias guest evidence")


def verify_root_env_marker(lines):
    from r800_qemu_user_init import HEARTBEAT_PREFIX
    alias=b"r800-zygote-rc: alias=PASS same-inode=1 bytes=392 label=PASS enforcing=1"
    marker=b"r800-root-env: path=/init.environ.rc bytes=621 label=rootfs mode=0644 enforcing=1 PASS"
    if ([x for x in lines if x.startswith(b"r800-root-env:")]!=[marker] or
            lines.count(alias)!=1 or lines.index(marker)<=lines.index(alias) or
            any(x.startswith(HEARTBEAT_PREFIX) for x in lines[:lines.index(marker)])):
        raise ValueError("Incomplete original root environment guest evidence")


def experiment_defaults_access(image,bootstrap,derived,inventory,policy_root,inputs,scratch,source,control,*,boot_script=None,zygote_access=None,root_env=None):
    import subprocess
    import tempfile
    from r800_wear51_init_payload import SIZE
    from r800_wear51_policy_boot import verified_blob
    from r800_qemu_selinux_transition import make_archive
    from r800_qemu_readonly_disks import command
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import observe_boot,kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_wear51_sm_disk_transport import verify_config
    from r800_wear51_sm_disk_policy import original_command
    result={"status":"REVIEW_REQUIRED","source_sha":source,"android_init_started":False,
            "property_service_ready_verified":False,"safe_to_flash":False}
    try:
        checkout_sha(source)
        if root_env is not None and zygote_access is None:
            raise ValueError("Root environment requires Zygote32 access control")
        if zygote_access is not None:
            if boot_script is not None:
                raise ValueError("Ambiguous guest experiment")
            from r800_wear51_boot_script import zygote_access_manifest
            baseline_access,script_disk,*args=zygote_access
            manifest=zygote_access_manifest(bootstrap,derived,*args)
            if (baseline_access["status"]!="VIRT_WEAR51_ORIGINAL_BOOT_SCRIPT_ENFORCING_ACCESS_ONLY" or
                    baseline_access["source_sha"]!=source or baseline_access["image_sha256"]!=script_disk["image_sha256"] or
                    script_disk["base_image_sha256"]!=derived["base_image_sha256"] or
                    any(baseline_access.get(k) is not True for k in ("guest_original_boot_script_read_verified",
                        "guest_all_members_read_verified","enforcing_verified","mount_noexec_verified","disk_hash_unchanged")) or
                    baseline_access["android_init_started"] is not False or baseline_access["safe_to_flash"] is not False):
                raise ValueError("Same-head original boot script enforcing control required")
        elif boot_script is None:
            manifest=defaults_manifest(bootstrap,derived)
        else:
            from r800_wear51_boot_script import boot_script_manifest
            baseline,script_report,script_root,baseline_access=boot_script
            manifest=boot_script_manifest(bootstrap,derived,baseline,script_report,script_root)
            if (baseline_access["status"]!="VIRT_WEAR51_ORIGINAL_BOOT_DEFAULTS_ENFORCING_ACCESS_ONLY" or
                    baseline_access["source_sha"]!=source or baseline_access["image_sha256"]!=baseline["image_sha256"] or
                    baseline_access["base_image_sha256"]!=derived["base_image_sha256"] or
                    any(baseline_access.get(k) is not True for k in ("guest_all_members_read_verified",
                        "enforcing_verified","mount_noexec_verified","disk_hash_unchanged")) or
                    baseline_access["android_init_started"] is not False or baseline_access["safe_to_flash"] is not False):
                raise ValueError("Same-head baseline enforcing access required")
        if (control["status"]!="VIRT_WEAR51_ORIGINAL_PROPERTY_BOOT_DEFAULTS_CHECKPOINT_ONLY" or
                control["source_sha"]!=source or derived["source_sha"]!=source or
                control["image_sha256"]!=derived["base_image_sha256"] or
                control["original_property_area_init_returned"] is not True or
                control["disk_hash_unchanged"] is not True or inventory["source_sha"]!=source or
                inventory["factory_sha256"]!=derived["factory_sha256"]):
            raise ValueError("Matching property checkpoint required")
        image,policy_root,inputs,scratch=map(Path,(image,policy_root,inputs,scratch))
        pin=derived["image_sha256"]
        verify_disk_pin(image,pin,SIZE)
        policy=verified_blob(inventory,policy_root)
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        if (control["policy_sha256"]!=sha(policy) or control["kernel_sha256"]!=kpin or
                control["config_sha256"]!=cfg["config_sha256"]):
            raise ValueError("Property checkpoint kernel/policy mismatch")
        if (boot_script is not None or zygote_access is not None) and (baseline_access["kernel_sha256"]!=kpin or
                baseline_access["config_sha256"]!=cfg["config_sha256"] or baseline_access["policy_sha256"]!=sha(policy)):
            raise ValueError("Boot script baseline kernel/policy mismatch")
        archive_members={"galwear-init-policy.list":manifest}
        if root_env is not None:
            from r800_wear51_boot_script import root_env_archive_input
            env_report,env_root,env_control=root_env
            if (env_control["status"]!="VIRT_WEAR51_ORIGINAL_ZYGOTE32_RC_ENFORCING_ACCESS_ONLY" or
                    env_control["source_sha"]!=source or env_control["image_sha256"]!=pin or
                    env_control["kernel_sha256"]!=kpin or env_control["config_sha256"]!=cfg["config_sha256"] or
                    env_control["policy_sha256"]!=sha(policy) or
                    any(env_control.get(k) is not True for k in ("guest_original_zygote32_rc_read_verified",
                        "guest_symlink_resolution_verified","enforcing_verified","mount_noexec_verified","disk_hash_unchanged")) or
                    any(env_control.get(k) is not False for k in ("root_environment_installed",
                        "android_init_started","safe_to_flash"))):
                raise ValueError("Same-head Zygote32 guest access control required")
            env_raw=root_env_archive_input(env_report,env_root,args[1],bootstrap)
            archive_members["init.environ.rc"]=env_raw
        pid1=inputs/("policy-pid1-root-env-access" if root_env is not None else
                     "policy-pid1-zygote-rc-access" if zygote_access is not None else "policy-pid1-init-defaults")
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,archive_members)
        with tempfile.TemporaryDirectory(prefix="defaults-access-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"defaults.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            result.update(image_sha256=pin,base_image_sha256=derived["base_image_sha256"],
                          kernel_sha256=kpin,config_sha256=cfg["config_sha256"],
                          policy_sha256=sha(policy),init_sha256=init_sha,archive_sha256=sha(archive))
            try:
                live=observe_boot(original_command(command(kernel,cpio,[{"name":"init_payload","path":image}])),log)
                markers=inspect_defaults_access(log.read_bytes(),bootstrap,derived,boot_script=boot_script,
                    zygote_manifest=manifest if zygote_access is not None else None,root_env=root_env is not None)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk_pin(image,pin,SIZE)
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if sha(kernel_bytes(kernel))!=kpin or verified_blob(inventory,policy_root)!=policy:
                raise ValueError("Boot-default access inputs changed")
            checkout_sha(source)
            if boot_script is not None:
                if boot_script_manifest(bootstrap,derived,baseline,script_report,script_root)!=manifest:
                    raise ValueError("Boot script guest manifest changed")
                result.update(boot_script_sha256=script_report["sha256"],baseline_image_sha256=baseline["image_sha256"])
            if zygote_access is not None:
                if zygote_access_manifest(bootstrap,derived,*args)!=manifest:
                    raise ValueError("Zygote32 guest manifest changed")
                result.update(boot_script_control_image_sha256=script_disk["image_sha256"],
                              direct_import_control_image_sha256=args[0]["image_sha256"])
            if root_env is not None:
                if root_env_archive_input(env_report,env_root,args[1],bootstrap)!=env_raw:
                    raise ValueError("Original root environment input changed")
                result.update(root_env_sha256=sha(env_raw),root_env_archive_mode=0o644,
                              root_env_archive_bytes=len(env_raw),root_env_archive_payload_verified=True,
                              zygote_access_control_archive_sha256=env_control["archive_sha256"])
            result.update(live,**markers,status=("VIRT_WEAR51_ORIGINAL_ROOT_ENV_ENFORCING_ACCESS_ONLY"
                          if root_env is not None else "VIRT_WEAR51_ORIGINAL_ZYGOTE32_RC_ENFORCING_ACCESS_ONLY"
                          if zygote_access is not None else "VIRT_WEAR51_ORIGINAL_BOOT_SCRIPT_ENFORCING_ACCESS_ONLY"
                          if boot_script is not None else "VIRT_WEAR51_ORIGINAL_BOOT_DEFAULTS_ENFORCING_ACCESS_ONLY"))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result


STOCK_DEFAULTS_TOKEN="galwear.stock_init_defaults=1"
FINGERPRINT_PREFIX=b"init: Setting property 'ro.build.fingerprint' to '"


def expected_fingerprint(partitions,derived,source):
    """Use matching original system/vendor identity, not a synthetic property."""
    if (partitions["source_sha"]!=source or partitions["factory_sha256"]!=derived["factory_sha256"]):
        raise ValueError("Fingerprint inventory provenance mismatch")
    rows={}
    for part,row in partitions["partitions"].items():
        base=partition_base(part)
        if base in rows or row["source_sha"]!=source:
            raise ValueError("Ambiguous fingerprint partition identity")
        rows[base]=row
    values=[]
    for base in ("system","vendor"):
        row=rows[base]
        selected=select_member(base,row["property_members"])
        if row["property_members"][selected]["sha256"]!=derived["members"][f"/{base}/build.prop"]["sha256"]:
            raise ValueError("Fingerprint source does not match derived disk")
        v=row["properties"]["unique_values"]
        fingerprint=v[f"ro.{base}.build.fingerprint"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",fingerprint):
            raise ValueError("Invalid donor build fingerprint")
        values.append(fingerprint)
    if values[0]!=values[1]:
        raise ValueError("Donor system and vendor fingerprint differ")
    return values[0]


def inspect_stock_defaults(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import (inspect_stock_init_entry,STOCK_ENTRY,STOCK_MOUNT,
        STOCK_PROPERTY_FAILURES,ODM_MISSING,stock_init_fatal,STOCK_PROPERTY_TOKEN)
    result=inspect_stock_init_entry(log)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    cmd=[x for x in lines if x.startswith(b"Kernel command line: ")]
    marker=FINGERPRINT_PREFIX+fingerprint.encode("ascii")+b"'"
    if (len(cmd)!=1 or cmd[0].split().count(STOCK_DEFAULTS_TOKEN.encode())!=1 or
            cmd[0].split().count(STOCK_PROPERTY_TOKEN.encode())!=1 or
            [x for x in lines if x.startswith(b"r800-init-defaults:")]!=[DEFAULTS_MOUNT] or
            not lines.index(DEFAULTS_MOUNT)<lines.index(STOCK_MOUNT)<lines.index(STOCK_ENTRY) or
            [x for x in lines if x.startswith(FINGERPRINT_PREFIX)]!=[marker] or
            not lines.index(STOCK_ENTRY)<lines.index(marker)):
        raise ValueError("Original donor fingerprint derivation not established")
    entry=lines.index(STOCK_ENTRY)
    stop=lines.index(marker)
    optional=[i for i,line in enumerate(lines) if line==ODM_MISSING]
    if optional and (odm_absent is not True or len(optional)!=1 or not entry<optional[0]<stop):
        raise ValueError("Unexpected missing ODM context")
    for i,line in enumerate(lines[entry+1:],entry+1):
        if line.startswith(STOCK_PROPERTY_FAILURES):
            raise ValueError("Original property initialization failed")
        if i<stop and i not in optional and (stock_init_fatal(line) or
                line.startswith((b"init: Could not read properties from '/",b"init: Could not read line from '/"))):
            raise ValueError("Failure before donor fingerprint checkpoint")
        if (line.startswith(b"init: Couldn't load property file '/system/build.prop'") or
                line.startswith(b"init: Couldn't load property file '/vendor/build.prop'") or
                line.startswith(b"init: Error setting property 'ro.build.fingerprint'") or
                (b"while loading .prop files" in line and line.startswith(b"init: Could not set '"))):
            raise ValueError("Original build property load or assignment failed")
    return {**result,"original_donor_fingerprint_derivation_observed":True,
            "original_property_area_init_returned":True,
            "stock_fingerprint_log":marker.decode("ascii"),"expected_donor_fingerprint":fingerprint,
            "original_build_prop_loaded_verified":False,"property_area_contents_verified":False,
            "fingerprint_property_readback_verified":False,"all_partition_property_paths_verified":False,
            "apex_tmpfs_mounted_by_init":False,"property_service_ready_verified":False,"safe_to_flash":False}


STOCK_APEX_TOKEN="galwear.stock_apex_prep=1"
APEX_ALIAS=b"r800-stock-apex: bootstrap-mountpoint=PASS empty-alias=1 ro=1 noexec=1"
RESTORECON_ENTRY=b"init: Running restorecon..."


def inspect_stock_apex_checkpoint(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import STOCK_MOUNT,stock_init_fatal
    result=inspect_stock_defaults(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    cmd=[x for x in lines if x.startswith(b"Kernel command line: ")]
    marker=FINGERPRINT_PREFIX+fingerprint.encode("ascii")+b"'"
    if (len(cmd)!=1 or cmd[0].split().count(STOCK_APEX_TOKEN.encode())!=1 or
            [x for x in lines if x.startswith(b"r800-stock-apex:")]!=[APEX_ALIAS] or
            lines.count(RESTORECON_ENTRY)!=1 or
            not lines.index(DEFAULTS_MOUNT)<lines.index(APEX_ALIAS)<lines.index(STOCK_MOUNT)<
                lines.index(marker)<lines.index(RESTORECON_ENTRY)):
        raise ValueError("Original extra filesystem checkpoint not established")
    stop=lines.index(RESTORECON_ENTRY)
    if any(stock_init_fatal(x) or (x.startswith(b"init: mount(") and b"failed" in x)
           for x in lines[lines.index(marker)+1:stop]):
        raise ValueError("Mount or init failure before restorecon")
    return {**result,"original_mount_extra_filesystems_return_observed":True,
            "original_restorecon_entry_observed":True,
            "stock_restorecon_log":RESTORECON_ENTRY.decode("ascii"),
            "bootstrap_apex_mountpoint_alias_verified":True,
            "apex_tmpfs_mounted_by_init":False,"apex_mount_table_verified":False,
            "apex_packages_activated_verified":False,"restorecon_completed_verified":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


STOCK_FILE_CONTEXT_TOKEN="galwear.stock_file_contexts=1"
POST_SERVICE_DONE=b"init: SetupMountNamespaces done"
POST_SERVICE_FAIL=b"init: SetupMountNamespaces failed"
PROPERTY_SOCKET_CREATED=(
    b"init: Created socket '/dev/socket/property_service_for_system', mode 660, user 0, group 1000",
    b"init: Created socket '/dev/socket/property_service', mode 666, user 0, group 0",
)


def stock_file_context_inputs(inventory,root):
    from r800_wear51_property_intake import FILE_CONTEXT_NAMES,file_context_member
    from r800_wear51_policy_boot import exact_platform_rule
    extras,pins={},{}
    parts=inventory["partitions"]
    bases=[partition_base(p) for p in parts]
    if len(set(bases))!=len(bases) or not REQUIRED<=set(bases)<=ALLOWED:
        raise ValueError("Incomplete original split file context inventory")
    for name,row in sorted(parts.items()):
        part=partition_base(name)
        _,member=file_context_member(row,part)
        filename=FILE_CONTEXT_NAMES[part]
        path=Path(root)/filename
        if (path.is_symlink() or not path.is_file() or path.stat().st_mode&0o222 or
                path.stat().st_size!=member["bytes"] or member["bytes"]>4*1024**2):
            raise ValueError("Invalid retained original file contexts: "+part)
        raw=path.read_bytes()
        if sha(raw)!=member["sha256"] or b"\0" in raw:
            raise ValueError("Original file contexts changed: "+part)
        extras[filename]=raw
        pins[filename]=sha(raw)
    if sum(map(len,extras.values()))>8*1024**2:
        raise ValueError("File context archive budget exceeded")
    for path in (b"/dev/socket/property_service",b"/dev/socket/property_service_for_system"):
        exact_platform_rule(extras["plat_file_contexts"],path,b"u:object_r:property_socket:s0",b"-s")
    return extras,pins


def post_service_marker(line):
    return line==POST_SERVICE_DONE or line.startswith(POST_SERVICE_FAIL+b":")


def inspect_stock_post_service(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_apex_checkpoint(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    cmd=[x for x in lines if x.startswith(b"Kernel command line: ")]
    stop=[i for i,line in enumerate(lines) if post_service_marker(line)]
    start=lines.index(RESTORECON_ENTRY)
    if (len(cmd)!=1 or cmd[0].split().count(STOCK_FILE_CONTEXT_TOKEN.encode())!=1 or
            len(stop)!=1 or stop[0]<=start):
        raise ValueError("Original post-Property-Service checkpoint not established")
    # StartPropertyService precedes SetupMountNamespaces in second stage.
    # An error in the latter can still prove that the earlier call returned.
    for line in lines[:stop[0]]:
        if (stock_init_fatal(line) or b"start_property_service socket creation failed" in line or
                b"epoll_ctl failed" in line or b"No path given to file labeling backend" in line or
                b"initialize_backend: Error" in line):
            raise ValueError("Failure before original post-service checkpoint")
    if any(b"start_property_service socket creation failed" in x for x in lines):
        raise ValueError("Mixed property service failure evidence")
    # Require each exact stock-init creation message, not merely a later checkpoint.
    # These are log observations, not live socket inode, label or protocol checks.
    socket_lines=[(i,x) for i,x in enumerate(lines)
                  if x.startswith(b"init: Created socket '/dev/socket/property_service")]
    if (len(socket_lines)!=len(PROPERTY_SOCKET_CREATED) or
            {x for _,x in socket_lines}!=set(PROPERTY_SOCKET_CREATED) or
            any(not start<i<stop[0] for i,_ in socket_lines)):
        raise ValueError("Original property socket creation logs missing or inconsistent")
    return {**result,"original_start_property_service_return_observed":True,
            "original_property_socket_creation_logs_verified":True,
            "original_property_socket_creation_logs":[x.decode("ascii") for _,x in socket_lines],
            "original_mount_namespace_checkpoint_log":lines[stop[0]].decode("utf-8","replace"),
            "original_mount_namespaces_done_observed":lines[stop[0]]==POST_SERVICE_DONE,
            "original_property_socket_runtime_labels_verified":False,
            "property_service_ready_verified":False,"property_protocol_roundtrip_verified":False,
            "restorecon_completed_verified":False,"safe_to_flash":False}


BOOT_SCRIPT_PARSE=b"init: Parsing file /system/etc/init/hw/init.rc..."
BOOT_SCRIPT_MISSING=b"init: Unable to read config file '/system/etc/init/hw/init.rc': open() failed: No such file or directory"
VENDOR_SUBCONTEXT=re.compile(rb"init: Forked subcontext for 'u:r:vendor_init:s0' with pid ([1-9][0-9]{0,8})")


def inspect_stock_boot_script(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_post_service(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    forks=[(i,VENDOR_SUBCONTEXT.fullmatch(x)) for i,x in enumerate(lines)
           if x.startswith(b"init: Forked subcontext for 'u:r:vendor_init:s0'")]
    if (lines.count(POST_SERVICE_DONE)!=1 or len(forks)!=1 or not forks[0][1] or
            int(forks[0][1].group(1))<=1 or lines.count(BOOT_SCRIPT_PARSE)!=1 or
            lines.count(BOOT_SCRIPT_MISSING)!=1 or not
            lines.index(POST_SERVICE_DONE)<forks[0][0]<lines.index(BOOT_SCRIPT_PARSE)<lines.index(BOOT_SCRIPT_MISSING)):
        raise ValueError("Original missing boot script checkpoint not established")
    stop=lines.index(BOOT_SCRIPT_MISSING)
    if any(stock_init_fatal(x) for x in lines[:stop]):
        raise ValueError("Fatal init error before boot script checkpoint")
    return {**result,"original_vendor_subcontext_fork_log_verified":True,
            "original_vendor_subcontext_pid":int(forks[0][1].group(1)),
            "original_boot_script_parse_attempt_observed":True,
            "original_boot_script_missing_observed":True,
            "original_boot_script_path":"/system/etc/init/hw/init.rc",
            "original_boot_script_parsed_verified":False,
            "vendor_init_runtime_verified":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


ROOT_ENV_PARSE=b"init: Parsing file /init.environ.rc..."


def inspect_stock_root_env_parse(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_post_service(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    forks=[(i,VENDOR_SUBCONTEXT.fullmatch(x)) for i,x in enumerate(lines)
           if x.startswith(b"init: Forked subcontext for 'u:r:vendor_init:s0'")]
    if (lines.count(POST_SERVICE_DONE)!=1 or len(forks)!=1 or not forks[0][1] or
            int(forks[0][1].group(1))<=1 or lines.count(BOOT_SCRIPT_PARSE)!=1 or
            lines.count(ROOT_ENV_PARSE)!=1 or BOOT_SCRIPT_MISSING in lines or not
            lines.index(POST_SERVICE_DONE)<forks[0][0]<lines.index(BOOT_SCRIPT_PARSE)<lines.index(ROOT_ENV_PARSE)):
        raise ValueError("Original root environment parser entry not established")
    stop=lines.index(ROOT_ENV_PARSE)
    if any(stock_init_fatal(x) or x.lower().startswith(b"init: starting service ") or
           (x.startswith(b"init: Unable to read config file ") and
            (b"/init.environ.rc" in x or b"/system/etc/init/hw/init.rc" in x))
           for x in lines[:stop+1]):
        raise ValueError("Failure or service start before original root RC parser checkpoint")
    if any(x.startswith(b"init: Unable to read config file ") and b"/init.environ.rc" in x for x in lines):
        raise ValueError("Original root environment read failure observed")
    return {**result,"original_vendor_subcontext_fork_log_verified":True,
            "original_boot_script_parse_attempt_observed":True,
            "original_root_env_parse_attempt_observed":True,
            "original_boot_script_missing_observed":False,
            "original_boot_script_parsed_verified":False,
            "effective_root_import_verified":False,"root_environment_actions_executed_verified":False,
            "dynamic_imports_resolved":False,"import_closure_verified":False,
            "service_start_absence_verified":False,"vendor_init_runtime_verified":False,
            "property_service_ready_verified":False,"safe_to_flash":False}


STOCK_IMPORT_PATHS=(
    "/init.environ.rc",
    "/system/etc/init/hw/init.usb.rc",
    "/init.unknown.rc",
    "/vendor/etc/init/hw/init.unknown.rc",
    "/system/etc/init/hw/init.usb.configfs.rc",
    "/system/etc/init/hw/init.zygote32.rc",
    "/system/etc/init/hw/init.boringssl.zygote32.rc",
)
STOCK_IMPORT_DIRECTORY=b"init: Parsing directory /system/etc/init..."


def stock_import_add(path):
    return f"init: Added '{path}' to import list".encode("ascii")


def stock_import_parse(path):
    return f"init: Parsing file {path}...".encode("ascii")


def stock_import_error(path,error):
    return f"init: Unable to read config file '{path}': open() failed: {error}".encode("ascii")


def inspect_stock_import_scan(log,fingerprint,*,odm_absent=False,boringssl_regular=False,rc_candidate=False,vendor_candidate=False):
    """Observe stock parser expansion and rejection, not an accepted import closure."""
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_root_env_parse(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    if lines.count(STOCK_IMPORT_DIRECTORY)!=1:
        raise ValueError("Original import directory checkpoint missing or duplicated")
    start=lines.index(BOOT_SCRIPT_PARSE)
    stop=lines.index(STOCK_IMPORT_DIRECTORY)
    expected_add=[stock_import_add(p) for p in STOCK_IMPORT_PATHS]
    expected_parse=[stock_import_parse(p) for p in STOCK_IMPORT_PATHS]
    failures={
        STOCK_IMPORT_PATHS[2]:"No such file or directory",
        STOCK_IMPORT_PATHS[3]:"No such file or directory",
        STOCK_IMPORT_PATHS[6]:"Too many symbolic links encountered",
    }
    if boringssl_regular:
        del failures[STOCK_IMPORT_PATHS[6]]
    if rc_candidate:
        if not boringssl_regular:
            raise ValueError("RC fixture requires regular BoringSSL control")
        del failures[STOCK_IMPORT_PATHS[2]]
    if vendor_candidate:
        if not rc_candidate:
            raise ValueError("Vendor fixture requires root RC control")
        del failures[STOCK_IMPORT_PATHS[3]]
    expected=[]
    for path in STOCK_IMPORT_PATHS:
        expected.append(stock_import_parse(path))
        if path in failures:
            expected.append(stock_import_error(path,failures[path]))
    relevant=[x for x in lines[start+1:stop] if
              x.startswith((b"init: Added ",b"init: Parsing file ",b"init: Unable to read config file "))]
    if (stop<=start or relevant!=expected_add+expected or
            any(lines.count(x)!=1 for x in expected_add+expected_parse+[
                stock_import_error(p,e) for p,e in failures.items()]) or
            any(stock_init_fatal(x) or x.lower().startswith(b"init: starting service ") for x in lines[:stop+1])):
        raise ValueError("Original import scan differs from observed donor parser sequence")
    # Later messages are retained in the console but are outside the checkpoint.
    return {**result,"original_import_list_expansion_observed":True,
            "original_import_scan_directory_entry_observed":True,
            "original_import_paths_observed":list(STOCK_IMPORT_PATHS),
            "original_import_failures_observed":failures,
            "zygote32_import_path_expansion_observed":True,
            "hardware_unknown_import_path_expansion_observed":True,
            "original_boringssl_alias_parser_open_rejected":not boringssl_regular,
            "original_boringssl_alias_parser_error":None if boringssl_regular else "ELOOP",
            **({"derived_boringssl_regular_parser_entry_observed":True,
                "derived_boringssl_regular_open_failure_observed":False,
                "derived_boringssl_regular_parse_completed_verified":False} if boringssl_regular else {}),
            **({"candidate_root_parser_entry_observed":True,
                "candidate_root_open_failure_observed":False,
                "candidate_root_parse_completed_verified":False} if rc_candidate else {}),
            **({"candidate_vendor_parser_entry_observed":True,
                "candidate_vendor_open_failure_observed":False,
                "candidate_vendor_parse_completed_verified":False} if vendor_candidate else {}),
            "root_env_read_failure_observed":False,
            "original_boot_script_parsed_verified":False,
            "effective_property_values_verified":False,
            "effective_root_import_verified":False,"dynamic_imports_resolved":False,
            "import_closure_verified":False,"service_start_absence_verified":False,
            "safe_to_flash":False}


CGROUP_ACTION=b"init: processing action (SetupCgroups) from (<Builtin Action>:0)"


def cgroup_action_boundary(lines):
    if CGROUP_ACTION not in lines:
        return None
    start=lines.index(CGROUP_ACTION)
    return next((i for i in range(start+1,len(lines)) if lines[i].startswith(b"init: processing action ")),None)


def inspect_stock_cgroup_action(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_import_scan(log,fingerprint,odm_absent=odm_absent,
                                    boringssl_regular=True,rc_candidate=True,vendor_candidate=True)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x) for x in log.replace(b"\r\n",b"\n").splitlines()]
    stop=cgroup_action_boundary(lines)
    if (lines.count(CGROUP_ACTION)!=1 or stop is None or
            lines.index(CGROUP_ACTION)<=lines.index(STOCK_IMPORT_DIRECTORY) or
            any(stock_init_fatal(x) or x.lower().startswith(b"init: starting service ") for x in lines[:stop+1])):
        raise ValueError("SetupCgroups action boundary not observed")
    messages=lines[lines.index(CGROUP_ACTION)+1:stop]
    if len(messages)>512:
        raise ValueError("Cgroups action console budget exceeded")
    return {**result,"setup_cgroups_action_entry_observed":True,
            "subsequent_init_action_observed":True,
            "subsequent_init_action":lines[stop].decode("utf-8","replace")[:512],
            "setup_cgroups_console_messages":[x.decode("utf-8","replace")[:1024] for x in messages],
            "kernel_cgroups_disabled_message_observed":any(b"Cgroups support in kernel is not enabled" in x for x in messages),
            "cgroup_setup_runtime_verified":False,"original_json_guest_read_verified":False,
            "effective_donor_merge_verified":False,"cgroup_v2_freezer_verified":False,"safe_to_flash":False}


KPTR_ACTION=b"init: processing action (SetKptrRestrict) from (<Builtin Action>:0)"


def kptr_action_boundary(lines):
    from r800_wear51_init_payload import stock_init_fatal
    if KPTR_ACTION not in lines:
        return None
    return next((i for i in range(lines.index(KPTR_ACTION)+1,len(lines)) if
                 lines[i].startswith(b"init: processing action ") or stock_init_fatal(lines[i])),None)


def inspect_stock_kptr_action(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_cgroup_action(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    stop=kptr_action_boundary(lines)
    if (lines.count(KPTR_ACTION)!=1 or stop is None or
            result["subsequent_init_action"]!=KPTR_ACTION.decode("ascii") or
            any(stock_init_fatal(x) or x.lower().startswith(b"init: starting service ") for x in lines[:stop])):
        raise ValueError("SetKptrRestrict action boundary not observed")
    messages=lines[lines.index(KPTR_ACTION)+1:stop]
    if len(messages)>512:
        raise ValueError("SetKptrRestrict console budget exceeded")
    fatal=stock_init_fatal(lines[stop])
    return {**result,"set_kptr_restrict_entry_observed":True,
            "kptr_action_following_action_observed":not fatal,
            "kptr_action_fatal_boundary_observed":fatal,
            "kptr_action_boundary":lines[stop].decode("utf-8","replace")[:512],
            "kptr_action_console_messages":[x.decode("utf-8","replace")[:1024] for x in messages],
            "kptr_restrict_open_failure_observed":any(b"Cannot open for reading: /proc/sys/kernel/kptr_restrict" in x for x in messages),
            "kptr_restrict_runtime_verified":False,"kptr_restrict_effective_value_verified":False,"safe_to_flash":False}


PERF_ACTION=b"init: processing action (TestPerfEventSelinux) from (<Builtin Action>:0)"
EARLY_INIT_ACTION=b"init: processing action (early-init) from (/system/etc/init/hw/init.rc:15)"
PERF_ENOSYS=b"init: Unexpected perf_event_open error: Function not implemented"


def inspect_stock_early_init_entry(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_kptr_action(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    if (lines.count(PERF_ACTION)!=1 or lines.count(EARLY_INIT_ACTION)!=1 or
            result["kptr_action_boundary"]!=PERF_ACTION.decode("ascii") or
            result["kptr_action_following_action_observed"] is not True or
            result["kptr_action_fatal_boundary_observed"] is not False):
        raise ValueError("Original early-init action entry not observed")
    start,stop=lines.index(PERF_ACTION),lines.index(EARLY_INIT_ACTION)
    if (stop<=start or any(stock_init_fatal(x) or x.lower().startswith(b"init: starting service ")
            for x in lines[:stop+1]) or
            any(x.startswith(b"init: processing action ") for x in lines[start+1:stop])):
        raise ValueError("Unexpected action sequence before early-init")
    messages=lines[start+1:stop]
    if len(messages)>512:
        raise ValueError("Perf action console budget exceeded")
    return {**result,"test_perf_event_selinux_action_observed":True,
            "perf_event_open_enosys_observed":PERF_ENOSYS in messages,
            "perf_action_console_messages":[x.decode("utf-8","replace")[:1024] for x in messages],
            "early_init_action_entry_observed":True,"early_init_action":EARLY_INIT_ACTION.decode("ascii"),
            "early_init_completed_verified":False,"perf_event_selinux_verified":False,
            "zygote_started":False,"safe_to_flash":False}


def perf_action_boundary(lines):
    from r800_wear51_init_payload import stock_init_fatal
    if PERF_ACTION not in lines:
        return None
    return next((i for i in range(lines.index(PERF_ACTION)+1,len(lines)) if
                 lines[i].startswith(b"init: processing action ") or stock_init_fatal(lines[i])),None)


def inspect_stock_perf_boundary(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    result=inspect_stock_kptr_action(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    stop=perf_action_boundary(lines)
    if (lines.count(PERF_ACTION)!=1 or stop is None or
            result["kptr_action_boundary"]!=PERF_ACTION.decode("ascii") or
            result["kptr_action_following_action_observed"] is not True or
            any(stock_init_fatal(x) or x.lower().startswith(b"init: starting service ") for x in lines[:stop])):
        raise ValueError("TestPerfEventSelinux boundary not observed")
    messages=lines[lines.index(PERF_ACTION)+1:stop]
    if len(messages)>512:
        raise ValueError("Perf action console budget exceeded")
    fatal=stock_init_fatal(lines[stop])
    if not fatal and lines[stop]!=EARLY_INIT_ACTION:
        raise ValueError("Unexpected action following TestPerfEventSelinux")
    return {**result,"test_perf_event_selinux_action_observed":True,
            "perf_event_open_enosys_observed":PERF_ENOSYS in messages,
            "perf_action_console_messages":[x.decode("utf-8","replace")[:1024] for x in messages],
            "perf_action_fatal_boundary_observed":fatal,
            "perf_action_boundary":lines[stop].decode("utf-8","replace")[:512],
            "early_init_action_entry_observed":not fatal,"early_init_completed_verified":False,
            "perf_event_selinux_verified":False,"zygote_started":False,"safe_to_flash":False}


def early_init_boundary(lines):
    from r800_wear51_init_payload import stock_init_fatal
    if EARLY_INIT_ACTION not in lines:
        return None
    return next((i for i in range(lines.index(EARLY_INIT_ACTION)+1,len(lines)) if
                 lines[i].startswith(b"init: processing action ") or
                 lines[i].lower().startswith((b"init: starting service ",b"init: could not start service ",
                    b"init: cannot start service ",b"init: unable to start service ")) or
                 stock_init_fatal(lines[i])),None)


def inspect_stock_early_init_boundary(log,fingerprint,*,odm_absent=False):
    from r800_wear51_init_payload import stock_init_fatal
    from r800_wear51_early_init import vendor_context_denials
    result=inspect_stock_perf_boundary(log,fingerprint,odm_absent=odm_absent)
    lines=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x)
           for x in log.replace(b"\r\n",b"\n").splitlines()]
    stop=early_init_boundary(lines)
    if (lines.count(EARLY_INIT_ACTION)!=1 or stop is None or
            result["early_init_action_entry_observed"] is not True or
            result["perf_event_open_enosys_observed"] is not False or
            result["perf_action_fatal_boundary_observed"] is not False):
        raise ValueError("Original early-init execution boundary not observed")
    messages=lines[lines.index(EARLY_INIT_ACTION)+1:stop]
    if len(messages)>1024:
        raise ValueError("Early-init console budget exceeded")
    boundary=lines[stop]
    kind=("FATAL" if stock_init_fatal(boundary) else
          "NEXT_ACTION" if boundary.startswith(b"init: processing action ") else "SERVICE_ATTEMPT")
    return {**result,"early_init_execution_boundary_observed":True,
            "early_init_boundary_kind":kind,"early_init_boundary":boundary.decode("utf-8","replace")[:1024],
            "early_init_console_messages":[x.decode("utf-8","replace")[:1024] for x in messages],
            "vendor_init_rootfs_file_context_read_denials":vendor_context_denials(messages),
            "early_init_completed_verified":False,"service_started_verified":False,
            "zygote_started":False,"safe_to_flash":False}


def root_etc_alias_input(report,source,factory):
    if (report.get("status")!="ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY" or
            report.get("partition")!="system" or report.get("source_sha")!=source or
            report.get("factory_sha256")!=factory or report.get("safe_to_flash") is not False):
        raise ValueError("Same-head original System inode evidence required")
    inode=report["cgroup_config_inventory"]["root_etc_inode"]
    target=inode.get("target")
    if (inode.get("status")!="SYMLINK_NOT_FOLLOWED" or target not in ("/system/etc","system/etc") or
            inode.get("bytes")!=len(target)):
        raise ValueError("Original root etc symlink not verified")
    return target.encode("ascii")


def observe_stock_defaults(args,log,fingerprint,*,odm_absent=False,apex_mode=False,file_context_mode=False,boot_script_mode=False,root_parse_mode=False,import_scan_mode=False,boringssl_regular=False,rc_candidate=False,vendor_candidate=False,cgroup_action=False,kptr_action=False,early_init=False,perf_action=False,early_boundary=False):
    import time
    import subprocess
    from r800_qemu_system_init import MAX_LOG
    from r800_wear51_init_payload import stock_init_fatal
    marker=RESTORECON_ENTRY if apex_mode else FINGERPRINT_PREFIX+fingerprint.encode("ascii")+b"'"
    if args.count("-nic")!=1 or args[args.index("-nic")+1]!="none" or args.count("-blockdev")!=1:
        raise ValueError("Stock defaults require isolated single-disk VM")
    if (boot_script_mode or root_parse_mode or import_scan_mode) and not file_context_mode:
        raise ValueError("Boot script diagnostic requires original file contexts")
    if cgroup_action and not (import_scan_mode and boringssl_regular and rc_candidate and vendor_candidate):
        raise ValueError("Cgroups action requires direct import control")
    if kptr_action and not cgroup_action:
        raise ValueError("SetKptrRestrict requires Cgroups control")
    if early_init and not kptr_action:
        raise ValueError("Early-init requires SetKptrRestrict checkpoint")
    if perf_action and not early_init:
        raise ValueError("Perf comparison requires early-init control")
    if early_boundary and not perf_action:
        raise ValueError("Early-init execution requires native perf control")
    deadline=time.monotonic()+25
    observed=False
    stopped=False
    with log.open("wb") as stream:
        proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
        try:
            while True:
                if log.stat().st_size>MAX_LOG:
                    raise ValueError("Stock defaults console exceeds bound")
                raw=log.read_bytes().replace(b"\r\n",b"\n")
                complete=[re.sub(rb"^\[\s*[0-9]+\.[0-9]+\]\s*",b"",x) for x in raw.split(b"\n")[:-1]]
                observed=(early_init_boundary(complete) is not None if early_boundary else
                          perf_action_boundary(complete) is not None if perf_action else
                          EARLY_INIT_ACTION in complete if early_init else
                          kptr_action_boundary(complete) is not None if kptr_action else
                          cgroup_action_boundary(complete) is not None if cgroup_action else
                          STOCK_IMPORT_DIRECTORY in complete if import_scan_mode else
                          ROOT_ENV_PARSE in complete if root_parse_mode else
                          BOOT_SCRIPT_MISSING in complete if boot_script_mode else
                          any(post_service_marker(x) for x in complete) if file_context_mode else marker in complete)
                if observed or any(stock_init_fatal(x) for x in complete) or proc.poll() is not None or time.monotonic()>=deadline:
                    break
                time.sleep(0.02)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
                stopped=True
            if log.stat().st_size>MAX_LOG:
                stream.truncate(MAX_LOG)
                raise ValueError("Stock defaults console exceeded bound; truncated")
    parser=(inspect_stock_import_scan if import_scan_mode else inspect_stock_root_env_parse if root_parse_mode else inspect_stock_boot_script if boot_script_mode else inspect_stock_post_service if file_context_mode
            else inspect_stock_apex_checkpoint if apex_mode else inspect_stock_defaults)
    if boringssl_regular and not import_scan_mode:
        raise ValueError("Regular RC comparison requires import scan")
    if early_boundary:
        result=inspect_stock_early_init_boundary(log.read_bytes(),fingerprint,odm_absent=odm_absent)
    elif perf_action:
        result=inspect_stock_perf_boundary(log.read_bytes(),fingerprint,odm_absent=odm_absent)
    elif early_init:
        result=inspect_stock_early_init_entry(log.read_bytes(),fingerprint,odm_absent=odm_absent)
    elif kptr_action:
        result=inspect_stock_kptr_action(log.read_bytes(),fingerprint,odm_absent=odm_absent)
    elif cgroup_action:
        result=inspect_stock_cgroup_action(log.read_bytes(),fingerprint,odm_absent=odm_absent)
    else:
        result=parser(log.read_bytes(),fingerprint,odm_absent=odm_absent,
                  **({"boringssl_regular":True} if boringssl_regular else {}),
                  **({"rc_candidate":True} if rc_candidate else {}),
                  **({"vendor_candidate":True} if vendor_candidate else {}))
    if not observed:
        raise ValueError("Requested stock init checkpoint not observed live")
    return {**result,"host_stopped_vm_after_observation":stopped,
            "guest_shutdown_graceful_verified":False}


def experiment_stock_defaults(image,bootstrap,derived,partitions,inventory,policy_root,inputs,scratch,source,access,prior,intake,*,apex_control=None,file_context_control=None,boot_script_control=None,root_parse=None,import_scan_control=None,boringssl_comparison=None,rc_candidate_comparison=None,vendor_candidate_comparison=None,cgroup_comparison=None,cgroup_etc_comparison=None,sysctl_comparison=None,early_init_control=None,perf_comparison=None,early_execution_control=None):
    import subprocess
    import tempfile
    from r800_wear51_init_payload import (SIZE,INIT_LIST_CONFIG,STOCK_TOKEN,STOCK_PROPERTY_TOKEN,
                                         stock_property_inputs,stock_odm_absent)
    from r800_wear51_policy_boot import verified_blob,verified_transition_contexts
    from r800_qemu_selinux_transition import make_archive
    from r800_qemu_readonly_disks import command
    from r800_qemu_guest_abi import verify_baseline,read_bounded_json
    from r800_qemu_system_init import kernel_bytes
    from r800_qemu_rootfs_preflight import verify_archive
    from r800_wear51_sm_disk_transport import verify_config
    from r800_wear51_sm_disk_policy import original_command
    result={"status":"REVIEW_REQUIRED","source_sha":source,"android_init_started":False,
            "original_build_prop_loaded_verified":False,"property_service_ready_verified":False,
            "apex_tmpfs_mounted_by_init":False,"safe_to_flash":False,"device_contacted":False}
    try:
        checkout_sha(source)
        if early_execution_control is not None and perf_comparison is None:
            raise ValueError("Early-init execution requires native perf comparison")
        if perf_comparison is not None and early_init_control is None:
            raise ValueError("Perf comparison requires original early-init control")
        if early_init_control is not None and sysctl_comparison is None:
            raise ValueError("Early-init requires native SYSCTL control")
        if sysctl_comparison is not None and cgroup_etc_comparison is None:
            raise ValueError("SYSCTL comparison requires root etc control")
        if cgroup_etc_comparison is not None and cgroup_comparison is None:
            raise ValueError("Root etc alias comparison requires Cgroups control")
        if cgroup_comparison is not None and vendor_candidate_comparison is None:
            raise ValueError("Cgroups comparison requires verified direct import controls")
        if vendor_candidate_comparison is not None and rc_candidate_comparison is None:
            raise ValueError("Vendor RC comparison requires root fixture control")
        if rc_candidate_comparison is not None and boringssl_comparison is None:
            raise ValueError("RC fixture comparison requires regular BoringSSL control")
        if boringssl_comparison is not None and import_scan_control is None:
            raise ValueError("Regular RC comparison requires original import scan")
        if import_scan_control is not None and root_parse is None:
            raise ValueError("Import scan requires original root parser inputs")
        if root_parse is not None:
            from r800_wear51_boot_script import zygote_access_manifest,root_env_archive_input
            minimal_image,minimal,missing,root_access,env_report,env_root,*zygote_args=root_parse
            control_pin=minimal["image_sha256"]
            defaults_manifest(bootstrap,minimal)
            verify_disk_pin(minimal_image,control_pin,SIZE)
            manifest=zygote_access_manifest(bootstrap,derived,*zygote_args)
            env_raw=root_env_archive_input(env_report,env_root,zygote_args[1],bootstrap)
            if (boot_script_control is None or
                    missing["status"]!="VIRT_WEAR51_ORIGINAL_BOOT_SCRIPT_MISSING_CHECKPOINT_ONLY" or
                    missing["source_sha"]!=source or missing["image_sha256"]!=control_pin or
                    missing["original_boot_script_missing_observed"] is not True or
                    missing["disk_hash_unchanged"] is not True or missing["safe_to_flash"] is not False or
                    root_access["status"]!="VIRT_WEAR51_ORIGINAL_ROOT_ENV_ENFORCING_ACCESS_ONLY" or
                    root_access["source_sha"]!=source or root_access["image_sha256"]!=derived["image_sha256"] or
                    root_access["root_env_sha256"]!=sha(env_raw) or
                    any(root_access.get(k) is not True for k in ("guest_original_root_env_read_verified",
                        "guest_symlink_resolution_verified","root_env_archive_payload_verified",
                        "enforcing_verified","mount_noexec_verified","disk_hash_unchanged")) or
                    any(root_access.get(k) is not False for k in ("android_init_started",
                        "effective_root_import_verified","original_boot_script_parsed_verified","safe_to_flash"))):
                raise ValueError("Same-head missing-script and original root access controls required")
        else:
            manifest=defaults_manifest(bootstrap,derived)
            control_pin=derived["image_sha256"]
        image,policy_root,inputs,scratch=map(Path,(image,policy_root,inputs,scratch))
        pin=derived["image_sha256"]
        if (derived["source_sha"]!=source or inventory["source_sha"]!=source or
                inventory["factory_sha256"]!=derived["factory_sha256"] or
                access["status"]!="VIRT_WEAR51_ORIGINAL_BOOT_DEFAULTS_ENFORCING_ACCESS_ONLY" or
                access["source_sha"]!=source or access["image_sha256"]!=control_pin or
                access["base_image_sha256"]!=derived["base_image_sha256"] or
                any(access.get(k) is not True for k in ("guest_boot_defaults_read_verified",
                    "guest_apex_mountpoint_label_verified","guest_all_members_read_verified",
                    "guest_apex_directory_bind_verified","disk_hash_unchanged","enforcing_verified","mount_noexec_verified")) or
                access["android_init_started"] is not False or
                prior["status"]!="VIRT_WEAR51_ORIGINAL_PROPERTY_BOOT_DEFAULTS_CHECKPOINT_ONLY" or
                prior["source_sha"]!=source or prior["image_sha256"]!=derived["base_image_sha256"] or
                prior["original_property_area_init_returned"] is not True or prior["disk_hash_unchanged"] is not True):
            raise ValueError("Same-head derived image and original property controls required")
        fingerprint=expected_fingerprint(partitions,derived,source)
        if apex_control is not None:
            if (apex_control["status"]!="VIRT_WEAR51_ORIGINAL_DONOR_FINGERPRINT_DERIVATION_ONLY" or
                    apex_control["source_sha"]!=source or apex_control["image_sha256"]!=control_pin or
                    apex_control["expected_donor_fingerprint"]!=fingerprint or
                    apex_control["original_donor_fingerprint_derivation_observed"] is not True or
                    apex_control["disk_hash_unchanged"] is not True or
                    apex_control["property_service_ready_verified"] is not False):
                raise ValueError("Same-head original fingerprint control required")
        verify_disk_pin(image,pin,SIZE)
        policy=verified_blob(inventory,policy_root)
        contexts=verified_transition_contexts(inventory,policy_root)
        if apex_control is not None:
            from r800_wear51_policy_boot import exact_platform_rule
            raw=(policy_root/"original-plat-file-contexts").read_bytes()
            if sha(raw)!=contexts["platform_file_contexts_sha256"]:
                raise ValueError("Original platform context identity mismatch")
            for path in (b"/apex",b"/bootstrap-apex"):
                exact_platform_rule(raw,path,b"u:object_r:apex_mnt_dir:s0",b"-d")
            if derived["source_inode_labels"]["/apex"]["context"]!="u:object_r:apex_mnt_dir:s0":
                raise ValueError("Original APEX inode type mismatch")
            result.update(bootstrap_apex_alias_is_synthetic=True,
                          bootstrap_apex_platform_rule_verified=True,
                          platform_file_contexts_sha256=sha(raw))
        kernel=inputs/"compat-policy-block-kernel/arch/arm64/boot/Image"
        kpin=verify_baseline(inputs/"compat-policy-block-baseline.json",kernel)
        cfg=read_bounded_json(inputs/"compat-policy-block-kernel/virt-config-evidence.json")
        verify_config(cfg,kpin)
        if any(x["policy_sha256"]!=sha(policy) or x["kernel_sha256"]!=kpin or x["config_sha256"]!=cfg["config_sha256"]
               for x in (access,prior)):
            raise ValueError("Original property control kernel/policy mismatch")
        context_extras,pins=stock_property_inputs(intake,policy_root,inventory)
        if pins!=prior["original_property_context_sha256"]:
            raise ValueError("Original split property contexts changed")
        extras={"galwear-init-policy.list":manifest,"linkerconfig/ld.config.txt":INIT_LIST_CONFIG.encode("ascii"),**context_extras}
        if file_context_control is not None:
            if (apex_control is None or
                    file_context_control["status"]!="VIRT_WEAR51_ORIGINAL_EXTRA_FILESYSTEMS_RESTORECON_ENTRY_ONLY" or
                    file_context_control["source_sha"]!=source or file_context_control["image_sha256"]!=control_pin or
                    file_context_control["policy_sha256"]!=sha(policy) or file_context_control["kernel_sha256"]!=kpin or
                    file_context_control["config_sha256"]!=cfg["config_sha256"] or
                    file_context_control["original_restorecon_entry_observed"] is not True or
                    file_context_control["disk_hash_unchanged"] is not True):
                raise ValueError("Matching restorecon control required")
            file_extras,file_pins=stock_file_context_inputs(inventory,policy_root)
            if file_pins["plat_file_contexts"]!=contexts["platform_file_contexts_sha256"]:
                raise ValueError("Platform file contexts identity mismatch")
            extras.update(file_extras)
            result.update(original_file_context_sha256=file_pins,original_file_context_archive_verified=True,
                          file_context_layout="root-ramdisk-fallback",property_socket_platform_rules_verified=True)
        if boot_script_control is not None:
            if (file_context_control is None or boot_script_control["status"]!="VIRT_WEAR51_ORIGINAL_POST_PROPERTY_SERVICE_CHECKPOINT_ONLY" or
                    boot_script_control["source_sha"]!=source or boot_script_control["image_sha256"]!=control_pin or
                    boot_script_control["kernel_sha256"]!=kpin or boot_script_control["config_sha256"]!=cfg["config_sha256"] or
                    boot_script_control["policy_sha256"]!=sha(policy) or boot_script_control["original_file_context_sha256"]!=file_pins or
                    any(boot_script_control.get(k) is not True for k in ("original_mount_namespaces_done_observed",
                        "original_property_socket_creation_logs_verified","disk_hash_unchanged")) or
                    boot_script_control["safe_to_flash"] is not False):
                raise ValueError("Matching post-Property-Service control required")
        if root_parse is not None:
            if any(row["kernel_sha256"]!=kpin or row["config_sha256"]!=cfg["config_sha256"] or
                   row["policy_sha256"]!=sha(policy) for row in (missing,root_access)):
                raise ValueError("Root parser control kernel/policy mismatch")
            if missing["original_file_context_sha256"]!=file_pins:
                raise ValueError("Root parser original file contexts mismatch")
            extras["init.environ.rc"]=env_raw
            result.update(root_env_archive_payload_verified=True,root_env_sha256=sha(env_raw),
                          missing_script_control_image_sha256=control_pin,
                          root_access_control_archive_sha256=root_access["archive_sha256"])
        pid1=inputs/("policy-pid1-stock-apex" if apex_control is not None else "policy-pid1-stock-defaults")
        archive,init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,extras)
        if import_scan_control is not None:
            ctrl=import_scan_control
            if (ctrl["status"]!="VIRT_WEAR51_ORIGINAL_ROOT_ENV_PARSE_ENTRY_ONLY" or
                    ctrl["source_sha"]!=source or ctrl["image_sha256"]!=pin or
                    ctrl["archive_sha256"]!=sha(archive) or ctrl["kernel_sha256"]!=kpin or
                    ctrl["config_sha256"]!=cfg["config_sha256"] or ctrl["policy_sha256"]!=sha(policy) or
                    ctrl["root_env_sha256"]!=sha(env_raw) or ctrl["original_file_context_sha256"]!=file_pins or
                    any(ctrl.get(k) is not True for k in ("original_root_env_parse_attempt_observed",
                        "root_env_archive_payload_verified","disk_hash_unchanged","minimal_control_disk_unchanged")) or
                    any(ctrl.get(k) is not False for k in ("original_boot_script_parsed_verified",
                        "effective_root_import_verified","import_closure_verified","safe_to_flash"))):
                raise ValueError("Same-head original root parser archive control required")
            result["root_parser_control_archive_sha256"]=ctrl["archive_sha256"]
        if boringssl_comparison is not None:
            variant_image,variant,scan=boringssl_comparison
            verify_boringssl_regular_delta(derived,variant)
            if (scan["status"]!="VIRT_WEAR51_ORIGINAL_RC_IMPORT_SCAN_ONLY" or
                    scan["source_sha"]!=source or scan["image_sha256"]!=pin or
                    scan["archive_sha256"]!=sha(archive) or scan["kernel_sha256"]!=kpin or
                    scan["config_sha256"]!=cfg["config_sha256"] or scan["policy_sha256"]!=sha(policy) or
                    scan["original_boringssl_alias_parser_error"]!="ELOOP" or
                    scan["original_import_paths_observed"]!=list(STOCK_IMPORT_PATHS) or
                    scan["original_import_failures_observed"]!={STOCK_IMPORT_PATHS[2]:"No such file or directory",
                        STOCK_IMPORT_PATHS[3]:"No such file or directory",STOCK_IMPORT_PATHS[6]:"Too many symbolic links encountered"} or
                    scan["disk_hash_unchanged"] is not True or scan["safe_to_flash"] is not False):
                raise ValueError("Same-head original ELOOP scan control required")
            original_image,original_pin=image,pin
            image,pin=Path(variant_image),variant["image_sha256"]
            verify_disk_pin(image,pin,SIZE)
            result.update(original_symlink_control_image_sha256=original_pin,
                          original_import_scan_control_archive_sha256=scan["archive_sha256"],
                          comparison_archive_identical=True,derived_boringssl_regular_inode=True,
                          original_donor_symlink_preserved_in_control=True)
        if rc_candidate_comparison is not None:
            from r800_wear51_rc_candidate import FIXTURE,read_bounded,validate_inert_fixture
            candidate,regular_scan=rc_candidate_comparison
            raw=read_bounded(Path(__file__).resolve().parents[1],FIXTURE)
            if (candidate.get("status")!="ISOLATED_COMMENT_ONLY_R800_RC_FIXTURE_REVIEW" or
                    candidate.get("source_sha")!=source or candidate.get("factory_sha256")!=derived["factory_sha256"] or
                    candidate.get("candidate_path")!=FIXTURE or candidate.get("candidate")!=validate_inert_fixture(raw) or
                    candidate.get("approved_reference_count")!=0 or
                    any(candidate.get(k) is not False for k in ("safe_to_flash","candidate_packaged","commands_executed",
                        "runtime_verified","android_init_parser_verified")) or
                    regular_scan.get("status")!="VIRT_WEAR51_DERIVED_BORINGSSL_REGULAR_RC_IMPORT_SCAN_ONLY" or
                    regular_scan.get("source_sha")!=source or regular_scan.get("image_sha256")!=pin or
                    regular_scan.get("archive_sha256")!=sha(archive) or regular_scan.get("kernel_sha256")!=kpin or
                    regular_scan.get("config_sha256")!=cfg["config_sha256"] or regular_scan.get("policy_sha256")!=sha(policy) or
                    regular_scan.get("original_import_failures_observed")!={p:"No such file or directory" for p in STOCK_IMPORT_PATHS[2:4]} or
                    regular_scan.get("disk_hash_unchanged") is not True or regular_scan.get("safe_to_flash") is not False):
                raise ValueError("Same-head inert fixture and regular RC control required")
            name=STOCK_IMPORT_PATHS[2].lstrip("/")
            if name in extras:
                raise ValueError("Candidate would replace existing archive member")
            control_archive_sha=sha(archive)
            archive,candidate_init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,{**extras,name:raw})
            if candidate_init_sha!=init_sha or sha(archive)==control_archive_sha:
                raise ValueError("RC candidate archive delta not observed")
            result.update(comparison_archive_identical=False,candidate_control_archive_sha256=control_archive_sha,
                          candidate_control_disk_sha256=pin,candidate_root_path=STOCK_IMPORT_PATHS[2],
                          candidate_rc_sha256=sha(raw),candidate_archive_single_extra_input=True,
                          effective_ro_hardware_verified=False,hardware_rc_selected=False)
        if vendor_candidate_comparison is not None:
            from r800_wear51_vendor_rc_fixture import verify_fixture_delta
            vendor_image,vendor_variant,root_scan=vendor_candidate_comparison
            verify_fixture_delta(variant,vendor_variant,raw)
            if (root_scan.get("status")!="VIRT_WEAR51_INERT_R800_RC_ROOT_IMPORT_SCAN_ONLY" or
                    root_scan.get("source_sha")!=source or root_scan.get("image_sha256")!=pin or
                    root_scan.get("archive_sha256")!=sha(archive) or root_scan.get("kernel_sha256")!=kpin or
                    root_scan.get("config_sha256")!=cfg["config_sha256"] or root_scan.get("policy_sha256")!=sha(policy) or
                    root_scan.get("candidate_rc_sha256")!=sha(raw) or
                    root_scan.get("original_import_failures_observed")!={STOCK_IMPORT_PATHS[3]:"No such file or directory"} or
                    root_scan.get("disk_hash_unchanged") is not True or root_scan.get("safe_to_flash") is not False):
                raise ValueError("Same-head root fixture parser control required")
            vendor_control_image,vendor_control_pin=image,pin
            image,pin=Path(vendor_image),vendor_variant["image_sha256"]
            verify_disk_pin(image,pin,SIZE)
            result.update(vendor_control_image_sha256=vendor_control_pin,
                          vendor_control_archive_sha256=root_scan["archive_sha256"],
                          vendor_comparison_archive_identical=True,vendor_fixture_delta_verified=True)
        if cgroup_comparison is not None:
            from r800_wear51_cgroup_payload import verify_control,verify_payload_delta
            cgroup_image,cgroup_disk,cgroup_build,direct_scan=cgroup_comparison
            verify_control(vendor_variant,direct_scan,cgroup_build,source)
            verify_payload_delta(vendor_variant,cgroup_disk,cgroup_build,source)
            if (direct_scan.get("archive_sha256")!=sha(archive) or
                    direct_scan.get("policy_sha256")!=sha(policy) or
                    direct_scan.get("kernel_sha256")!=kpin or
                    direct_scan.get("config_sha256")!=cfg["config_sha256"]):
                raise ValueError("Same archive, policy and direct import kernel control required")
            cgroup_control_image,cgroup_control_pin=image,pin
            cgroup_control_kernel,cgroup_control_kpin=kernel,kpin
            kernel=inputs/"cgroups-kernel/arch/arm64/boot/Image"
            kpin=verify_baseline(inputs/"cgroups-baseline.json",kernel)
            cfg=read_bounded_json(inputs/"cgroups-kernel/virt-config-evidence.json")
            verify_config(cfg,kpin,cgroups=True)
            if cfg!=cgroup_build["variant"] or kpin==cgroup_control_kpin:
                raise ValueError("Cgroups kernel evidence mismatch")
            image,pin=Path(cgroup_image),cgroup_disk["image_sha256"]
            verify_disk_pin(image,pin,SIZE)
            result.update(cgroups_control_image_sha256=cgroup_control_pin,
                          cgroups_control_kernel_sha256=cgroup_control_kpin,
                          cgroups_comparison_archive_identical=True,cgroups_payload_delta_verified=True,
                          diagnostic_cgroups_kernel=True)
        if cgroup_etc_comparison is not None:
            system_report,action_control=cgroup_etc_comparison
            alias=root_etc_alias_input(system_report,source,derived["factory_sha256"])
            messages=action_control.get("setup_cgroups_console_messages",[])
            if (action_control.get("status")!="VIRT_WEAR51_ORIGINAL_SETUP_CGROUPS_ACTION_BOUNDARY_ONLY" or
                    action_control.get("source_sha")!=source or action_control.get("archive_sha256")!=sha(archive) or
                    action_control.get("image_sha256")!=pin or action_control.get("kernel_sha256")!=kpin or
                    action_control.get("config_sha256")!=cfg["config_sha256"] or
                    action_control.get("policy_sha256")!=sha(policy) or
                    action_control.get("disk_hash_unchanged") is not True or action_control.get("safe_to_flash") is not False or
                    not any("Failed to read task profiles from /etc/cgroups.json: No such file or directory" in x for x in messages)):
                raise ValueError("Same-head root etc ENOENT control required")
            alias_control_archive=sha(archive)
            archive,alias_init_sha=make_archive(pid1/"init",pid1/"initramfs-evidence.json",policy,
                {**extras,name:raw},root_etc_alias=alias)
            if alias_init_sha!=init_sha or sha(archive)==alias_control_archive:
                raise ValueError("Root etc alias archive delta not observed")
            result.update(root_etc_alias_target=alias.decode("ascii"),
                          root_etc_alias_source_inode_verified=True,root_etc_alias_original_label_preserved=False,
                          root_etc_control_archive_sha256=alias_control_archive,
                          root_etc_archive_single_symlink_added=True,
                          root_etc_control_disk_sha256=pin,root_etc_control_kernel_sha256=kpin,
                          cgroups_comparison_archive_identical=False)
        if sysctl_comparison is not None:
            sysctl_build,alias_scan=sysctl_comparison
            if (sysctl_build.get("status")!="VIRT_CGROUPS_SYSCTL_KERNEL_COMPILE_AND_GENERIC_BASELINE_ONLY" or
                    sysctl_build.get("source_sha")!=source or sysctl_build.get("control")!=cfg or
                    sysctl_build.get("safe_to_flash") is not False or
                    sysctl_build.get("target_kernel_changed") is not False or
                    alias_scan.get("status")!="VIRT_WEAR51_ROOT_ETC_ALIAS_SETUP_CGROUPS_BOUNDARY_ONLY" or
                    alias_scan.get("source_sha")!=source or alias_scan.get("archive_sha256")!=sha(archive) or
                    alias_scan.get("image_sha256")!=pin or alias_scan.get("kernel_sha256")!=kpin or
                    alias_scan.get("config_sha256")!=cfg["config_sha256"] or alias_scan.get("policy_sha256")!=sha(policy) or
                    alias_scan.get("root_etc_enoent_message_observed") is not False or
                    alias_scan.get("subsequent_init_action")!=KPTR_ACTION.decode("ascii") or
                    alias_scan.get("disk_hash_unchanged") is not True or alias_scan.get("safe_to_flash") is not False):
                raise ValueError("Same-head SYSCTL build and root etc checkpoint required")
            sysctl_control_kernel,sysctl_control_kpin=kernel,kpin
            kernel=inputs/"sysctl-kernel/arch/arm64/boot/Image"
            kpin=verify_baseline(inputs/"sysctl-baseline.json",kernel)
            cfg=read_bounded_json(inputs/"sysctl-kernel/virt-config-evidence.json")
            verify_config(cfg,kpin,cgroups=True,sysctl=True)
            if cfg!=sysctl_build["variant"] or kpin==sysctl_control_kpin:
                raise ValueError("SYSCTL kernel provenance mismatch")
            result.update(sysctl_control_kernel_sha256=sysctl_control_kpin,
                          sysctl_control_archive_sha256=sha(archive),sysctl_control_disk_sha256=pin,
                          sysctl_comparison_archive_identical=True,sysctl_comparison_disk_identical=True)
        if early_init_control is not None:
            ctrl=early_init_control
            if (ctrl.get("status")!="VIRT_WEAR51_NATIVE_SYSCTL_KPTR_ACTION_BOUNDARY_ONLY" or
                    ctrl.get("source_sha")!=source or ctrl.get("archive_sha256")!=sha(archive) or
                    ctrl.get("image_sha256")!=pin or ctrl.get("kernel_sha256")!=kpin or
                    ctrl.get("config_sha256")!=cfg["config_sha256"] or ctrl.get("policy_sha256")!=sha(policy) or
                    ctrl.get("kptr_action_boundary")!=PERF_ACTION.decode("ascii") or
                    ctrl.get("kptr_action_following_action_observed") is not True or
                    ctrl.get("kptr_action_fatal_boundary_observed") is not False or
                    ctrl.get("kptr_restrict_open_failure_observed") is not False or
                    ctrl.get("disk_hash_unchanged") is not True or ctrl.get("safe_to_flash") is not False):
                raise ValueError("Same-head native SYSCTL control required")
            result["early_init_comparison_inputs_identical"]=True
        if perf_comparison is not None:
            perf_build,early_scan=perf_comparison
            if (perf_build.get("status")!="VIRT_NATIVE_PERF_KERNEL_COMPILE_AND_GENERIC_BASELINE_ONLY" or
                    perf_build.get("source_sha")!=source or perf_build.get("control")!=cfg or
                    perf_build.get("safe_to_flash") is not False or perf_build.get("target_kernel_changed") is not False or
                    early_scan.get("status")!="VIRT_WEAR51_ORIGINAL_EARLY_INIT_ACTION_ENTRY_ONLY" or
                    early_scan.get("source_sha")!=source or early_scan.get("archive_sha256")!=sha(archive) or
                    early_scan.get("image_sha256")!=pin or early_scan.get("kernel_sha256")!=kpin or
                    early_scan.get("config_sha256")!=cfg["config_sha256"] or early_scan.get("policy_sha256")!=sha(policy) or
                    early_scan.get("perf_event_open_enosys_observed") is not True or
                    early_scan.get("early_init_action_entry_observed") is not True or
                    early_scan.get("disk_hash_unchanged") is not True or early_scan.get("safe_to_flash") is not False):
                raise ValueError("Same-head perf ENOSYS control required")
            perf_control_kernel,perf_control_kpin=kernel,kpin
            kernel=inputs/"perf-kernel/arch/arm64/boot/Image"
            kpin=verify_baseline(inputs/"perf-baseline.json",kernel)
            cfg=read_bounded_json(inputs/"perf-kernel/virt-config-evidence.json")
            verify_config(cfg,kpin,cgroups=True,sysctl=True,perf=True)
            if cfg!=perf_build["variant"] or kpin==perf_control_kpin:
                raise ValueError("Perf kernel provenance mismatch")
            result.update(perf_control_kernel_sha256=perf_control_kpin,
                          perf_control_archive_sha256=sha(archive),perf_control_disk_sha256=pin,
                          perf_comparison_archive_identical=True,perf_comparison_disk_identical=True,
                          early_init_comparison_inputs_identical=False)
        if early_execution_control is not None:
            ctrl=early_execution_control
            if (ctrl.get("status")!="VIRT_WEAR51_NATIVE_PERF_ACTION_BOUNDARY_ONLY" or
                    ctrl.get("source_sha")!=source or ctrl.get("archive_sha256")!=sha(archive) or
                    ctrl.get("image_sha256")!=pin or ctrl.get("kernel_sha256")!=kpin or
                    ctrl.get("config_sha256")!=cfg["config_sha256"] or ctrl.get("policy_sha256")!=sha(policy) or
                    ctrl.get("perf_event_open_enosys_observed") is not False or
                    ctrl.get("early_init_action_entry_observed") is not True or
                    ctrl.get("perf_action_fatal_boundary_observed") is not False or
                    ctrl.get("disk_hash_unchanged") is not True or ctrl.get("safe_to_flash") is not False):
                raise ValueError("Same-head native perf early-init entry control required")
            result["early_execution_inputs_identical"]=True
        with tempfile.TemporaryDirectory(prefix="stock-defaults-",dir=scratch) as temp:
            work=Path(temp)
            cpio,log=work/"stock-defaults.cpio",work/"console.log"
            cpio.write_bytes(archive)
            verify_archive(cpio,archive)
            args=original_command(command(kernel,cpio,[{"name":"init_payload","path":image}]))
            args[args.index("-append")+1]+=" "+" ".join((STOCK_TOKEN,STOCK_PROPERTY_TOKEN,STOCK_DEFAULTS_TOKEN))
            if apex_control is not None:
                args[args.index("-append")+1]+=" "+STOCK_APEX_TOKEN
            if file_context_control is not None:
                args[args.index("-append")+1]+=" "+STOCK_FILE_CONTEXT_TOKEN
            result.update(image_sha256=pin,base_image_sha256=derived["base_image_sha256"],
                          kernel_sha256=kpin,config_sha256=cfg["config_sha256"],policy_sha256=sha(policy),
                          init_sha256=init_sha,archive_sha256=sha(archive),
                          original_property_context_sha256=pins,original_init_sha256=bootstrap["original_init_sha256"],
                          expected_donor_fingerprint=fingerprint,synthetic_linker_namespace=True,
                          first_stage_original_verified=False,guest_launch_attempted=True)
            try:
                observed=observe_stock_defaults(args,log,fingerprint,odm_absent=stock_odm_absent(intake,inventory),
                                                apex_mode=apex_control is not None,
                                                file_context_mode=file_context_control is not None,
                                                boot_script_mode=boot_script_control is not None and root_parse is None,
                                                root_parse_mode=root_parse is not None and import_scan_control is None,
                                                import_scan_mode=import_scan_control is not None,
                                                boringssl_regular=boringssl_comparison is not None,
                                                rc_candidate=rc_candidate_comparison is not None,
                                                vendor_candidate=vendor_candidate_comparison is not None,
                                                cgroup_action=cgroup_comparison is not None,
                                                kptr_action=sysctl_comparison is not None,
                                                early_init=early_init_control is not None,
                                                perf_action=perf_comparison is not None,
                                                early_boundary=early_execution_control is not None)
            finally:
                if log.is_file():
                    result["console_tail"]=log.read_bytes()[-16384:].decode("utf-8","replace")
                verify_disk_pin(image,pin,SIZE)
                result["disk_hash_unchanged"]=True
            verify_archive(cpio,archive)
            if (sha(kernel_bytes(kernel))!=kpin or verified_blob(inventory,policy_root)!=policy or
                    stock_property_inputs(intake,policy_root,inventory)!=(context_extras,pins)):
                raise ValueError("Stock defaults inputs changed")
            checkout_sha(source)
            if file_context_control is not None and stock_file_context_inputs(inventory,policy_root)!=(file_extras,file_pins):
                raise ValueError("Original file context inputs changed")
            if root_parse is not None:
                verify_disk_pin(minimal_image,control_pin,SIZE)
                if (zygote_access_manifest(bootstrap,derived,*zygote_args)!=manifest or
                        root_env_archive_input(env_report,env_root,zygote_args[1],bootstrap)!=env_raw):
                    raise ValueError("Original root parser inputs changed")
                result["minimal_control_disk_unchanged"]=True
            if boringssl_comparison is not None:
                verify_disk_pin(original_image,original_pin,SIZE)
                verify_boringssl_regular_delta(derived,variant)
                result["original_symlink_control_disk_unchanged"]=True
            if rc_candidate_comparison is not None:
                if read_bounded(Path(__file__).resolve().parents[1],FIXTURE)!=raw:
                    raise ValueError("Inert candidate changed during experiment")
                result["candidate_control_disk_unchanged"]=True
            if vendor_candidate_comparison is not None:
                verify_disk_pin(vendor_control_image,vendor_control_pin,SIZE)
                verify_fixture_delta(variant,vendor_variant,raw)
                result["vendor_control_disk_unchanged"]=True
            if cgroup_comparison is not None:
                verify_disk_pin(cgroup_control_image,cgroup_control_pin,SIZE)
                if sha(kernel_bytes(cgroup_control_kernel))!=cgroup_control_kpin:
                    raise ValueError("Cgroups control kernel changed")
                verify_payload_delta(vendor_variant,cgroup_disk,cgroup_build,source)
                result["cgroups_control_disk_and_kernel_unchanged"]=True
            if cgroup_etc_comparison is not None:
                if root_etc_alias_input(system_report,source,derived["factory_sha256"])!=alias:
                    raise ValueError("Root etc alias evidence changed")
                result["root_etc_enoent_message_observed"]=any(
                    "Failed to read task profiles from /etc/cgroups.json: No such file or directory" in x
                    for x in observed["setup_cgroups_console_messages"])
            if sysctl_comparison is not None:
                if sha(kernel_bytes(sysctl_control_kernel))!=sysctl_control_kpin:
                    raise ValueError("SYSCTL control kernel changed")
                result["sysctl_control_kernel_unchanged"]=True
            if perf_comparison is not None:
                if sha(kernel_bytes(perf_control_kernel))!=perf_control_kpin:
                    raise ValueError("Perf control kernel changed")
                result["perf_control_kernel_unchanged"]=True
            result.update(observed,status=("VIRT_WEAR51_EARLY_INIT_EXECUTION_BOUNDARY_ONLY"
                          if early_execution_control is not None else "VIRT_WEAR51_NATIVE_PERF_ACTION_BOUNDARY_ONLY"
                          if perf_comparison is not None else "VIRT_WEAR51_ORIGINAL_EARLY_INIT_ACTION_ENTRY_ONLY"
                          if early_init_control is not None else "VIRT_WEAR51_NATIVE_SYSCTL_KPTR_ACTION_BOUNDARY_ONLY"
                          if sysctl_comparison is not None else "VIRT_WEAR51_ROOT_ETC_ALIAS_SETUP_CGROUPS_BOUNDARY_ONLY"
                          if cgroup_etc_comparison is not None else "VIRT_WEAR51_ORIGINAL_SETUP_CGROUPS_ACTION_BOUNDARY_ONLY"
                          if cgroup_comparison is not None else "VIRT_WEAR51_INERT_R800_ROOT_VENDOR_DIRECT_IMPORT_SCAN_ONLY"
                          if vendor_candidate_comparison is not None else "VIRT_WEAR51_INERT_R800_RC_ROOT_IMPORT_SCAN_ONLY"
                          if rc_candidate_comparison is not None else "VIRT_WEAR51_DERIVED_BORINGSSL_REGULAR_RC_IMPORT_SCAN_ONLY"
                          if boringssl_comparison is not None else "VIRT_WEAR51_ORIGINAL_RC_IMPORT_SCAN_ONLY"
                          if import_scan_control is not None else "VIRT_WEAR51_ORIGINAL_ROOT_ENV_PARSE_ENTRY_ONLY"
                          if root_parse is not None else "VIRT_WEAR51_ORIGINAL_BOOT_SCRIPT_MISSING_CHECKPOINT_ONLY"
                          if boot_script_control is not None else
                          "VIRT_WEAR51_ORIGINAL_POST_PROPERTY_SERVICE_CHECKPOINT_ONLY"
                          if file_context_control is not None else
                          "VIRT_WEAR51_ORIGINAL_EXTRA_FILESYSTEMS_RESTORECON_ENTRY_ONLY"
                          if apex_control is not None else "VIRT_WEAR51_ORIGINAL_DONOR_FINGERPRINT_DERIVATION_ONLY"))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
