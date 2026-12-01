#!/usr/bin/env python3
"""Private synthetic executable disk; never substitutes or modifies donor data."""
from pathlib import Path
import re
import shutil
import stat
import subprocess
from r800_wear51_sm_labeled_image import sha,stream_sha256,inspect_ext4_features

SIZE=16*1024**2
EXEC="/servicemanager"
ROOT_CONTEXT="u:object_r:system_file:s0"
EXEC_CONTEXT="u:object_r:servicemanager_exec:s0"

def verify_disk(path,pin):
    if (path.is_symlink() or not path.is_file() or path.resolve()!=path.absolute()
            or path.stat().st_size!=SIZE):
        raise ValueError("Invalid separate diagnostic disk")
    with path.open("rb") as stream:
        if stream_sha256(stream)!=pin:
            raise ValueError("Diagnostic disk identity mismatch")

def build(root,binary,pin,labels,*,shell_context=None):
    if not 0<len(binary)<=2*1024**2 or sha(binary)!=pin:
        raise ValueError("Diagnostic executable identity mismatch")
    if labels.get("/system/bin")!=ROOT_CONTEXT or labels.get("/system/bin/servicemanager")!=EXEC_CONTEXT:
        raise ValueError("Missing verified donor type for synthetic probe")
    tools={n:shutil.which(n) for n in ("mke2fs","debugfs","e2fsck","dumpe2fs")}
    if not all(tools.values()):
        raise ValueError("EXT4 tools unavailable")
    if re.search(r'[\s"\\]',str(root)):
        raise ValueError("Unsafe workspace path")
    root.mkdir(mode=0o700,exist_ok=False)
    tree=root/"tree"
    tree.mkdir(mode=0o755)
    executable=tree/"servicemanager"
    executable.write_bytes(binary)
    executable.chmod(0o555)
    entries=[("/",ROOT_CONTEXT,0o755),(EXEC,EXEC_CONTEXT,0o555)]
    if shell_context is not None:
        if shell_context!="u:object_r:shell_exec:s0":
            raise ValueError("Unverified shell executable context")
        client=tree/"shell"
        client.write_bytes(binary)
        client.chmod(0o555)
        entries.append(("/shell",shell_context,0o555))
    image=root/"diagnostic.ext4"
    with image.open("xb") as out:
        out.truncate(SIZE)

    def call(name,*args):
        return subprocess.run([tools[name],*map(str,args)],check=True,capture_output=True,timeout=60)
    # Exact legacy-compatible feature set, independent of host defaults.
    call("mke2fs","-q","-F","-t","ext4","-b","4096","-I","256","-m","0",
         "-O","none,extent,filetype,dir_index,ext_attr,sparse_super,large_file","-d",tree,image)
    features=inspect_ext4_features(call("dumpe2fs","-h",image).stdout.decode("ascii"))
    for index,(path,context,mode) in enumerate(entries):
        source=root/("context-"+str(index))
        raw=context.encode("ascii")+b"\0"
        source.write_bytes(raw)
        script=root/("commands-"+str(index))
        script.write_text("\n".join((f"ea_set -f {source} {path} security.selinux",
            f"set_inode_field {path} uid 0",f"set_inode_field {path} gid 0"))+"\n")
        call("debugfs","-w","-f",script,image)
        out=root/("readback-"+str(index))
        call("debugfs","-R",f"ea_get -f {out} {path} security.selinux",image)
        info=call("debugfs","-R",f"stat {path}",image).stdout.decode("ascii")
        if (out.read_bytes()!=raw or not re.search(r"User:\s+0\s+Group:\s+0(?:\s|$)",info)
                or not re.search(r"Mode:\s+0*"+format(mode,"o")+r"(?:\s|$)",info)):
            raise ValueError("Diagnostic inode label/metadata mismatch: "+path)
    for index,(path,_,mode) in enumerate(entries):
        if mode!=0o555:
            continue
        dumped=root/("readback-binary-"+str(index))
        call("debugfs","-R",f"dump {path} {dumped}",image)
        if dumped.stat().st_size!=len(binary) or sha(dumped.read_bytes())!=pin:
            raise ValueError("Diagnostic executable readback mismatch")
    call("e2fsck","-f","-n",image)
    image.chmod(0o400)
    with image.open("rb") as stream:
        digest=stream_sha256(stream)
    verify_disk(image,digest)
    return image,{"status":"PRIVATE_SYNTHETIC_SM_DIAGNOSTIC_DISK_ONLY","image_sha256":digest,
        "image_bytes":SIZE,"diagnostic_sha256":pin,"ext4_features":features,
        "root_context":ROOT_CONTEXT,"executable_context":EXEC_CONTEXT,
        "shell_diagnostic_context":shell_context,
        "original_service_manager_included":False,"offline_label_readback_verified":True,
        "safe_to_flash":False}
