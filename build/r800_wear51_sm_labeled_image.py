#!/usr/bin/env python3
"""Offline, disposable ext4 payload with platform-derived SELinux xattrs.

No host mount, policy load, block device or release artifact. APEX-specific
and split file-context precedence are not established by this experiment.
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

def validate_path(path):
    if (not isinstance(path,str) or len(path)>512 or not PATH_PATTERN.fullmatch(path)
            or any(x in (".","..") for x in path.split("/"))
            or path.split("/")[1] not in ("system","apex","linkerconfig")):
        raise ValueError("Unexpected ServiceManager image member path")

class Option(ctypes.Structure):
    _fields_=[("type",ctypes.c_int),("value",ctypes.c_char_p)]

def resolve_labels(context_file,paths):
    """Use libselinux file-label matching only, no host policy validation."""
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
            validate_path(path)
            value=ctypes.c_char_p()
            if lib.selabel_lookup_raw(handle,ctypes.byref(value),path.encode("ascii"),mode):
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
    if labels.get(SERVICE)!="u:object_r:servicemanager_exec:s0":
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

def prepare(members,payload,contexts,context_pin,scratch):
    result={"status":"REVIEW_REQUIRED","host_mounted":False,
            "guest_mounted":False,"service_manager_started":False,
            "full_split_context_resolution_verified":False,
            "apex_specific_contexts_verified":False,"safe_to_flash":False}
    try:
        paths,total=validate_members(members,payload)
        if not 0<len(contexts)<=MAX_CONTEXTS or sha(contexts)!=context_pin or b"\0" in contexts:
            raise ValueError("Original platform context identity mismatch")
        tools={name:shutil.which(name) for name in ("mke2fs","debugfs","e2fsck")}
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
            labels=resolve_labels(context_file,paths)
            result["platform_labels"]=labels
            result["platform_label_count"]=len(labels)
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
            subprocess.run([tools["mke2fs"],"-q","-F","-t","ext4","-b","4096",
                            "-O","^64bit,^metadata_csum,^metadata_csum_seed,^orphan_file",
                            "-d",str(tree),str(image)],check=True,capture_output=True,timeout=60)
            script=root/"label.commands"
            label_files={}
            commands=[]
            for path,context in sorted(labels.items()):
                if context not in label_files:
                    file=root/("context-"+str(len(label_files)))
                    file.write_bytes(context.encode("ascii")+b"\0")
                    label_files[context]=file
                commands.extend((f"ea_set -f {label_files[context]} {path} security.selinux",
                                 f"set_inode_field {path} uid 0",
                                 f"set_inode_field {path} gid 0"))
            script.write_text("\n".join(commands)+"\n")
            subprocess.run([tools["debugfs"],"-w","-f",str(script),str(image)],
                           check=True,capture_output=True,timeout=60)
            subprocess.run([tools["e2fsck"],"-f","-n",str(image)],check=True,
                           capture_output=True,timeout=60)
            # Independent read-only readback. debugfs exit status alone is not evidence.
            for path,context in sorted(labels.items()):
                out=root/"xattr"
                subprocess.run([tools["debugfs"],"-R",f"ea_get -f {out} {path} security.selinux",str(image)],
                               check=True,capture_output=True,timeout=10)
                if not out.is_file() or out.read_bytes()!=context.encode("ascii")+b"\0":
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
                image_hash=hashlib.file_digest(stream,"sha256").hexdigest()
            result.update(status="PRIVATE_SM_PLATFORM_LABELED_EXT4_READBACK_ONLY",
                          image_sha256=image_hash,image_bytes=image.stat().st_size,
                          verified_payload_bytes=total,xattr_readback_verified=True,
                          payload_readback_verified=True,ownership_readback_verified=True,
                          image_retained=False,linker_alias_included=False,
                          synthetic_linker_config_included="/linkerconfig/ld.config.txt" in members)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result
