#!/usr/bin/env python3
"""Offline, disposable ext4 payload with platform-derived SELinux xattrs.

No host mount, policy load, block device or release artifact. APEX-specific
contexts are read from the original APEX filesystem when available.
Full split file-context precedence is not established by this experiment.
"""
import ctypes
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

MAX_BYTES=128*1024**2
MAX_CONTEXTS=4*1024**2
MAX_MEMBERS=256
SERVICE="/system/bin/servicemanager"
PATH_PATTERN=re.compile(r"/(?:[A-Za-z0-9_+.-]+/)*[A-Za-z0-9_+.-]+")
CONTEXT_PATTERN=re.compile(rb"u:object_r:[A-Za-z0-9_]+:s0")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def stream_sha256(stream):
    """Bounded-memory SHA-256, compatible with the Python 3.10 CI runner."""
    digest=hashlib.sha256()
    for block in iter(lambda:stream.read(1024*1024),b""):
        digest.update(block)
    return digest.hexdigest()

def validate_path(path):
    if (not isinstance(path,str) or len(path)>512 or not PATH_PATTERN.fullmatch(path)
            or any(x in (".","..") for x in path.split("/"))
            or path.split("/")[1] not in ("system","apex","linkerconfig")):
        raise ValueError("Unexpected ServiceManager image member path")

class Option(ctypes.Structure):
    _fields_=[("type",ctypes.c_int),("value",ctypes.c_char_p)]

def resolve_labels(context_file,paths,*,property_storage=False,property_socket=False,loop_nodes=False,dm_nodes=False):
    """Use libselinux file-label matching only, no host policy validation."""
    if sum((property_storage,property_socket,loop_nodes,dm_nodes))>1:
        raise ValueError("Conflicting diagnostic label modes")
    if dm_nodes and paths!={"/dev/device-mapper":stat.S_IFCHR,"/apex":stat.S_IFDIR,
                           "/apex/com.android.runtime@1":stat.S_IFDIR}:
        raise ValueError("Unexpected device mapper or APEX mountpoint label paths")
    if loop_nodes and paths!={"/dev":stat.S_IFDIR,"/dev/block":stat.S_IFDIR,
                              "/dev/loop-control":stat.S_IFCHR,
                              "/dev/block/loop0":stat.S_IFBLK,"/dev/block/loop1":stat.S_IFBLK}:
        raise ValueError("Unexpected loop device label paths")
    if property_socket and paths!={"/dev/socket":stat.S_IFDIR,"/dev/socket/property_service":stat.S_IFSOCK}:
        raise ValueError("Unexpected property socket label paths")
    if property_storage and set(paths)!={"/dev/__properties__","/dev/__properties__/property_info"}:
        raise ValueError("Unexpected property storage label paths")
    lib=ctypes.CDLL("libselinux.so.1",use_errno=True)
    lib.selabel_open.argtypes=[ctypes.c_uint,ctypes.POINTER(Option),ctypes.c_uint]
    lib.selabel_open.restype=ctypes.c_void_p
    lib.selabel_lookup_raw.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_char_p),ctypes.c_char_p,ctypes.c_int]
    lib.selabel_lookup_raw.restype=ctypes.c_int
    lib.selabel_close.argtypes=[ctypes.c_void_p]
    lib.freecon.argtypes=[ctypes.c_char_p]
    options=(Option*1)(Option(3,os.fsencode(context_file))) # SELABEL_OPT_PATH
    handle=lib.selabel_open(0,options,1) # SELABEL_CTX_FILE
    if not handle:
        raise ValueError("Cannot open isolated platform file contexts")
    labels={}
    try:
        for path,mode in sorted(paths.items()):
            if not property_storage and not property_socket and not loop_nodes and not dm_nodes:
                validate_path(path)
            value=ctypes.c_char_p()
            ctypes.set_errno(0)
            if lib.selabel_lookup_raw(handle,ctypes.byref(value),path.encode("ascii"),mode):
                # A dynamically created mountpoint need not have a static
                # file_contexts rule. Preserve ENOENT, never invent a label.
                if dm_nodes and path=="/apex/com.android.runtime@1" and ctypes.get_errno()==2:
                    labels[path]=None
                    continue
                raise ValueError("Unresolved platform file context: "+path)
            try:
                raw=value.value
                if not raw or not CONTEXT_PATTERN.fullmatch(raw):
                    raise ValueError("Unexpected platform context: "+path)
                labels[path]=raw.decode("ascii")
            finally:
                lib.freecon(value)
    finally:
        lib.selabel_close(handle)
    if property_storage:
        if (labels["/dev/__properties__"]!="u:object_r:properties_device:s0" or
                labels["/dev/__properties__/property_info"]!="u:object_r:property_info:s0"):
            raise ValueError("Unexpected original property storage labels: "+str(labels))
    elif property_socket:
        if labels!={"/dev/socket":"u:object_r:socket_device:s0",
                    "/dev/socket/property_service":"u:object_r:property_socket:s0"}:
            raise ValueError("Unexpected original property socket labels: "+str(labels))
    elif loop_nodes:
        if labels["/dev"]!="u:object_r:device:s0" or labels["/dev/block"]!="u:object_r:block_device:s0":
            raise ValueError("Unexpected original loop parent directory labels")
    elif dm_nodes:
        pass  # Report actual original platform lookup; do not assume types.
    elif labels.get(SERVICE)!="u:object_r:servicemanager_exec:s0":
        raise ValueError("Original ServiceManager executable context not resolved")
    return labels

def validate_members(members,payload):
    if set(members)!=set(payload) or not 1<=len(members)<=MAX_MEMBERS or SERVICE not in members:
        raise ValueError("Incomplete bounded payload")
    paths={}
    total=0
    for path,record in sorted(members.items()):
        validate_path(path)
        raw=payload[path]
        total+=len(raw)
        if (not raw or total>MAX_BYTES or len(raw)!=record["bytes"] or
                sha(raw)!=record["sha256"] or record["mode"] not in (0o444,0o555)):
            raise ValueError("Unverified payload member: "+path)
        paths[path]=stat.S_IFREG|record["mode"]
        for parent in Path(path).parents:
            if str(parent)!="/":
                if str(parent) in members:
                    raise ValueError("Payload directory collides with file")
                paths[str(parent)]=stat.S_IFDIR|0o755
    if len(paths)>2*MAX_MEMBERS:
        raise ValueError("Payload directory budget exceeded")
    return paths,total

def apex_origin(path):
    """Map mounted APEX paths back to the exact extracted filesystem."""
    from r800_wear51_art_probe import PREFIX
    validate_path(path)
    matches=[(key,path[len(prefix):] or "/") for key,prefix in PREFIX.items()
             if key!="system" and (path==prefix or path.startswith(prefix+"/"))]
    if len(matches)!=1:
        raise ValueError("Unexpected original APEX provider: "+path)
    return matches[0]

def read_original_xattr(tool,image,path,mode,scratch):
    """Require the actual inode type and xattr; no host context fallback."""
    if path!="/" and (not PATH_PATTERN.fullmatch(path) or
                      any(x in (".","..") for x in path.split("/"))):
        raise ValueError("Unexpected APEX source inode path")
    meta=subprocess.run([str(tool),"-R","stat "+path,str(image)],
                        check=True,capture_output=True,text=True,timeout=10).stdout
    expected="directory" if stat.S_ISDIR(mode) else "symlink" if stat.S_ISLNK(mode) else "regular"
    if not re.search(r"\bType:\s+"+expected+r"\b",meta):
        raise ValueError("Original APEX inode type mismatch: "+path)
    with tempfile.TemporaryDirectory(prefix="apex-xattr-",dir=scratch) as tmp:
        target=Path(tmp)/"context"
        # Relative output name avoids debugfs whitespace parsing.
        subprocess.run([str(tool),"-R","ea_get -f context "+path+" security.selinux",str(Path(image).resolve())],
                       cwd=tmp,check=True,capture_output=True,timeout=10)
        if not target.is_file() or not 1<=target.stat().st_size<=256:
            raise ValueError("Missing original APEX SELinux xattr: "+path)
        raw=target.read_bytes()
    value=raw[:-1] if raw.endswith(b"\0") else raw
    if not CONTEXT_PATTERN.fullmatch(value):
        raise ValueError("Invalid original APEX SELinux xattr: "+path)
    return value.decode("ascii"),raw

def original_apex_labels(paths,members,sources):
    from r800_framework_inventory import ext4_member, MAX_MEMBER
    labels,evidence,raw_labels,pins={},{},{},{}
    for path,mode in sorted(paths.items()):
        if not path.startswith("/apex/"):
            continue
        provider,relative=apex_origin(path)
        if provider not in sources:
            raise ValueError("Original APEX source unavailable: "+provider)
        tool,image,scratch=sources[provider]
        image=Path(image)
        if image.is_symlink() or not image.is_file():
            raise ValueError("Expected private original APEX image")
        if provider not in pins:
            with image.open("rb") as stream:
                pins[provider]=stream_sha256(stream)
        context,raw=read_original_xattr(tool,image,relative,mode,scratch)
        if path in members:
            data=ext4_member(tool,image,relative,MAX_MEMBER,scratch)
            if data is None or len(data)!=members[path]["bytes"] or sha(data)!=members[path]["sha256"]:
                raise ValueError("Original APEX payload identity mismatch: "+path)
        labels[path]=context
        raw_labels[path]=raw
        evidence[path]={"provider":provider,"source_path":relative,"context":context,
                        "source_xattr_sha256":sha(raw),"source_image_sha256":pins[provider]}
    for provider,pin in pins.items():
        with Path(sources[provider][1]).open("rb") as stream:
            if stream_sha256(stream)!=pin:
                raise ValueError("Original APEX source changed")
    return labels,raw_labels,evidence

# Kernel 4.19-compatible feature subset, checked against the actual superblock.
EXT4_ALLOWED_FEATURES=frozenset("""
has_journal ext_attr resize_inode dir_index filetype extent flex_bg
sparse_super large_file huge_file dir_nlink extra_isize uninit_bg
""".split())
EXT4_REQUIRED_FEATURES=frozenset(("ext_attr","filetype","extent"))

def mkfs_options(version_output):
    match=re.search(r"(?m)^mke2fs (\d+)\.(\d+)(?:\.(\d+))?\b",version_output)
    if not match:
        raise ValueError("Unrecognized mke2fs version")
    version=tuple(int(x or 0) for x in match.groups())
    if version<(1,46,0):
        raise ValueError("Unsupported old mke2fs version")
    # orphan_file was added in e2fsprogs 1.47. Older tools reject even
    # a request to disable an unknown feature.
    disabled=["^64bit","^metadata_csum","^metadata_csum_seed"]
    if version>=(1,47,0):
        disabled.append("^orphan_file")
    return ".".join(str(x) for x in version),",".join(disabled)

def inspect_ext4_features(output):
    rows=re.findall(r"(?m)^Filesystem features:\s*([^\r\n]+)$",output)
    blocks=re.findall(r"(?m)^Block size:\s*(\d+)\s*$",output)
    if len(rows)!=1 or blocks!=["4096"]:
        raise ValueError("Incomplete EXT4 superblock evidence")
    features=set(rows[0].split())
    if not EXT4_REQUIRED_FEATURES<=features or not features<=EXT4_ALLOWED_FEATURES:
        raise ValueError("EXT4 features outside kernel 4.19 subset: "+str(sorted(features)))
    return sorted(features)

def prepare(members,payload,contexts,context_pin,scratch,*,sources=None,guest_inputs=None):
    result={"status":"REVIEW_REQUIRED","host_mounted":False,
            "guest_mounted":False,"service_manager_started":False,
            "full_split_context_resolution_verified":False,
            "apex_specific_contexts_verified":False,"safe_to_flash":False}
    try:
        paths,total=validate_members(members,payload)
        if not 0<len(contexts)<=MAX_CONTEXTS or sha(contexts)!=context_pin or b"\0" in contexts:
            raise ValueError("Original platform context identity mismatch")
        tools={name:shutil.which(name) for name in ("mke2fs","debugfs","e2fsck","dumpe2fs")}
        if not all(tools.values()):
            raise ValueError("Required ext4 tools unavailable")
        result["platform_file_contexts_sha256"]=context_pin
        result["member_count"]=len(members)
        with tempfile.TemporaryDirectory(prefix="sm-labeled-image-",dir=scratch) as tmp:
            root=Path(tmp)
            # debugfs command files use whitespace-delimited arguments.
            if re.search(r'[\s"\\]',str(root)):
                raise ValueError("Unsafe private workspace path")
            tree=root/"tree"
            tree.mkdir()
            context_file=root/"file_contexts"
            context_file.write_bytes(contexts)
            platform_paths={path:mode for path,mode in paths.items() if not path.startswith("/apex/")}
            if any(path.startswith("/apex/") for path in paths) and sources is None:
                raise ValueError("Original APEX sources required for xattrs")
            apex_labels,apex_raw,apex_evidence=original_apex_labels(paths,members,sources or {})
            result["original_apex_labels"]=apex_evidence
            platform_labels=resolve_labels(context_file,platform_paths)
            result["platform_labels"]=platform_labels
            result["platform_label_count"]=len(platform_labels)
            labels={**platform_labels,**apex_labels}
            if set(labels)!=set(paths):
                raise ValueError("Incomplete file and directory label set")
            raw_labels={**{path:context.encode("ascii")+b"\0" for path,context in platform_labels.items()},**apex_raw}
            result["apex_label_count"]=len(apex_labels)
            for path,mode in sorted(paths.items(),key=lambda row:(row[0].count("/"),row[0])):
                target=tree/path.lstrip("/")
                if stat.S_ISDIR(mode):
                    target.mkdir()
                else:
                    target.write_bytes(payload[path])
                target.chmod(mode&0o777)
            image=root/"payload.ext4"
            # Fixed bounded regular file; old-kernel-compatible feature set.
            with image.open("xb") as out:
                out.truncate(192*1024**2)
            version=subprocess.run([tools["mke2fs"],"-V"],check=True,capture_output=True,
                                   text=True,timeout=10)
            release,options=mkfs_options(version.stdout+"\n"+version.stderr)
            result.update(mke2fs_version=release,mke2fs_feature_options=options)
            subprocess.run([tools["mke2fs"],"-q","-F","-t","ext4","-b","4096",
                            "-O",options,"-d",str(tree),str(image)],check=True,capture_output=True,timeout=60)
            superblock=subprocess.run([tools["dumpe2fs"],"-h",str(image)],check=True,
                                     capture_output=True,text=True,timeout=10).stdout
            result["ext4_features"]=inspect_ext4_features(superblock)
            script=root/"label.commands"
            label_files={}
            commands=[]
            for path,raw in sorted(raw_labels.items()):
                if raw not in label_files:
                    file=root/("context-"+str(len(label_files)))
                    file.write_bytes(raw)
                    label_files[raw]=file
                commands.extend((f"ea_set -f {label_files[raw]} {path} security.selinux",
                                 f"set_inode_field {path} uid 0",
                                 f"set_inode_field {path} gid 0"))
            script.write_text("\n".join(commands)+"\n")
            subprocess.run([tools["debugfs"],"-w","-f",str(script),str(image)],
                           check=True,capture_output=True,timeout=60)
            subprocess.run([tools["e2fsck"],"-f","-n",str(image)],check=True,
                           capture_output=True,timeout=60)
            # Independent read-only readback. debugfs exit status alone is not evidence.
            for path,raw in sorted(raw_labels.items()):
                out=root/"xattr"
                subprocess.run([tools["debugfs"],"-R",f"ea_get -f {out} {path} security.selinux",str(image)],
                               check=True,capture_output=True,timeout=10)
                if not out.is_file() or out.read_bytes()!=raw:
                    raise ValueError("EXT4 SELinux xattr readback mismatch: "+path)
                out.unlink()
                info=subprocess.run([tools["debugfs"],"-R",f"stat {path}",str(image)],
                                     check=True,capture_output=True,text=True,timeout=10).stdout
                if not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info):
                    raise ValueError("EXT4 owner readback mismatch: "+path)
                if not re.search(r"Mode:\s+0*"+format(paths[path]&0o777,"o")+r"(?:\s|$)",info):
                    raise ValueError("EXT4 mode readback mismatch: "+path)
                if path in members:
                    out=root/"member"
                    subprocess.run([tools["debugfs"],"-R",f"dump {path} {out}",str(image)],
                                   check=True,capture_output=True,timeout=10)
                    if not out.is_file() or out.stat().st_size!=members[path]["bytes"] or sha(out.read_bytes())!=members[path]["sha256"]:
                        raise ValueError("EXT4 member readback mismatch: "+path)
                    out.unlink()
            if sha(context_file.read_bytes())!=context_pin:
                raise ValueError("Platform file contexts changed")
            with image.open("rb") as stream:
                image_hash=stream_sha256(stream)
            result.update(status="PRIVATE_SM_ORIGINAL_APEX_PLATFORM_LABELED_EXT4_READBACK_ONLY",
                          original_apex_xattrs_readback_verified=bool(apex_evidence),
                          apex_specific_contexts_verified=False,
                          image_sha256=image_hash,image_bytes=image.stat().st_size,
                          verified_payload_bytes=total,xattr_readback_verified=True,
                          payload_readback_verified=True,ownership_readback_verified=True,
                          image_retained=False,linker_alias_included=False,
                          synthetic_linker_config_included="/linkerconfig/ld.config.txt" in members)
            if guest_inputs is not None:
                from r800_wear51_sm_disk_transport import experiment
                result["guest_transport"]=experiment(image,result,guest_inputs,root)
                if result["guest_transport"].get("status")=="VIRT_WEAR51_ORIGINAL_SM_EXT4_TRANSPORT_ONLY":
                    # Retain exactly one private copy until all original partition
                    # policy identities have been checked. Never upload this file.
                    stage=guest_inputs.parent/"private-cil"
                    if stage.is_dir() and not stage.is_symlink() and stage.stat().st_mode&0o077==0:
                        target=stage/"sm-original-payload.ext4"
                        with image.open("rb") as src,target.open("xb") as dst:
                            shutil.copyfileobj(src,dst,1024*1024)
                        target.chmod(0o400)
                        from r800_wear51_sm_disk_transport import verify_image
                        verify_image(target,image_hash)
                        result["private_policy_comparison_staged"]=True
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
        if isinstance(exc,subprocess.CalledProcessError):
            for name in ("stdout","stderr"):
                value=getattr(exc,name,None)
                if isinstance(value,bytes):
                    value=value.decode("utf-8","replace")
                if isinstance(value,str):
                    result["tool_"+name]=value[-2048:]
    return result
