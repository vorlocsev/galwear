#!/usr/bin/env python3
"""Private deterministic initramfs payload for the next full-system experiment.

Only exact files from the verified app_process32 sandbox are transferred.
No PID1, device nodes, host mounts, boot, release or firmware image.
"""
import hashlib
import os
from pathlib import Path
import re
import stat

MAX_BYTES=256*1024**2
MAX_FILES=1024
ALIAS="/system/bin/linker"
ALIAS_TARGET="../../apex/com.android.runtime/bin/linker"
EXECUTABLES={"/system/bin/app_process32","/apex/com.android.runtime/bin/linker"}
CONFIG="/linkerconfig/ld.config.txt"
FIXTURE="/data/probe.dex"
PROPERTIES="/data/galwear-version-property-area"
LIB=re.compile(r"/(?:system/lib|apex/com[.]android[.](?:art|runtime|os[.]statsd|i18n|neuralnetworks|tethering)/lib(?:/bionic)?)/[A-Za-z0-9_.+~@-]+[.]so")
JAR=re.compile(r"/(?:system/framework|apex/com[.]android[.](?:art|i18n|tethering)/javalib)/[A-Za-z0-9_.+-]+[.]jar")
LOCALE=re.compile(r"/apex/com[.]android[.](?:i18n/etc/icu/icudt[0-9]{2,3}l[.]dat|tzdata/etc/tz/versioned/8/(?:tz_version|tzdata|tzlookup[.]xml|telephonylookup[.]xml|icu/(?:metaZones|windowsZones|zoneinfo64|timezoneTypes)[.]res))")
SHA=re.compile(r"[0-9a-f]{64}")

def binder_boundary(case):
    messages="\n".join(r["message"] for r in case["logdw_records"])
    return (case["status"]=="REVIEW_REQUIRED" and case["exit_code"]==134
            and case["timeout"] is False and case["output_capped"] is False
            and "Binder driver '/dev/binder' could not be opened" in case["stderr_tail"]
            and "Load libframework-connectivity-tiramisu-jni.so using APEX ns com_android_tethering" in messages
            and "framework-connectivity-t.jar: ok" in messages
            and "at com.android.internal.os.RuntimeInit.nativeFinishInit(Native method)" in messages
            and "FATAL EXCEPTION: main" not in messages)

def manifest(result):
    from r800_wear51_art_probe import app_process_arguments, app_classpath
    if not binder_boundary(result["connectivity_jni_case"]):
        raise ValueError("Verified original Binder boundary required")
    if result["connectivity_arguments"]!=app_process_arguments(framework=True,connectivity=True):
        raise ValueError("Unexpected original tool arguments")
    members={}
    def add(path,digest,kind):
        if not SHA.fullmatch(digest) or path in members:
            raise ValueError("Invalid or duplicate payload evidence")
        if kind=="elf":
            valid=path in EXECUTABLES or bool(LIB.fullmatch(path))
        elif kind=="jar":
            valid=bool(JAR.fullmatch(path))
        elif kind=="locale":
            valid=bool(LOCALE.fullmatch(path))
        else:
            valid=path=={"linker_config":CONFIG,"java_fixture":FIXTURE,
                        "property_fixture":PROPERTIES,"public_libraries":"/system/etc/public.libraries.txt"}[kind]
        if not valid:
            raise ValueError("Unexpected payload member: "+path)
        members[path]={"sha256":digest,"kind":kind,"mode":0o555 if path in EXECUTABLES else 0o444}
    for path,digest in result["connectivity_jni_staged_sha256"].items():
        add(path,digest,"elf")
    for name,row in result["art_jars"]["members"].items():
        add("/apex/com.android.art/javalib/"+name,row["sha256"],"jar")
    for row in (result["icu_jar"],result["framework_jar"]):
        add(row["path"],row["sha256"],"jar")
    for path,row in result["connectivity_jar_evidence"]["members"].items():
        add(path,row["sha256"],"jar")
    for path,row in result["locale_data"]["members"].items():
        add(path,row["sha256"],"locale")
    add(result["public_libraries"]["path"],result["public_libraries"]["sha256"],"public_libraries")
    add(CONFIG,result["connectivity_jni_config_sha256"],"linker_config")
    add(FIXTURE,result["fixture_sha256"],"java_fixture")
    add(PROPERTIES,result["version_property_fixture"]["sha256"],"property_fixture")
    if not EXECUTABLES<=members.keys() or {p for p,r in members.items() if r["kind"]=="jar"}!=set(app_classpath(framework=True,connectivity=True)):
        raise ValueError("Incomplete full-system executable or Java manifest")
    if len(members)>MAX_FILES:
        raise ValueError("Payload file count exceeds budget")
    return members

def snapshots(guest,members):
    total=0
    payload={}
    root=guest.resolve(strict=True)
    for path,row in sorted(members.items()):
        target=guest/path.lstrip("/")
        if target.is_symlink() or target.resolve(strict=True)!=root/path.lstrip("/") or not target.is_file():
            raise ValueError("Unexpected symlink or nonregular file: "+path)
        size=target.stat().st_size
        if not 0<size<=MAX_BYTES-total:
            raise ValueError("Payload byte budget exceeded")
        data=target.read_bytes()
        if len(data)!=size or hashlib.sha256(data).hexdigest()!=row["sha256"]:
            raise ValueError("Original payload digest mismatch: "+path)
        if path==PROPERTIES and len(data)!=128*1024:
            raise ValueError("Unexpected property fixture size")
        if path in EXECUTABLES and not target.stat().st_mode & 0o111:
            raise ValueError("Original executable mode missing")
        payload[path]=data
        row["bytes"]=size
        total+=size
    alias=guest/ALIAS.lstrip("/")
    if not alias.is_symlink() or str(alias.readlink())!=ALIAS_TARGET:
        raise ValueError("Unexpected original linker alias")
    return payload

def archive_entries(members,payload):
    dirs=set()
    for path in (*members,ALIAS):
        parts=path.lstrip("/").split("/")
        dirs.update("/".join(parts[:i]) for i in range(1,len(parts)))
    rows=[(d,0o040755,b"") for d in sorted(dirs,key=lambda p:(p.count("/"),p))]
    rows.extend((p.lstrip("/"),0o100000|members[p]["mode"],payload[p]) for p in sorted(members))
    rows.append((ALIAS.lstrip("/"),0o120777,ALIAS_TARGET.encode()))
    rows.append(("TRAILER!!!",0,b""))
    return rows

def write_newc(path,rows):
    with path.open("xb") as stream:
        for i,(name,mode,data) in enumerate(rows,1):
            raw=name.encode("ascii")+b"\0"
            header=(i,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(data),0,0,0,0,len(raw),0)
            stream.write(b"070701"+b"".join(f"{n:08x}".encode() for n in header))
            stream.write(raw)
            stream.write(bytes((-stream.tell())%4))
            stream.write(data)
            stream.write(bytes((-stream.tell())%4))
            if stream.tell()>MAX_BYTES:
                raise ValueError("Full-system archive exceeds budget")
    path.chmod(0o400)

def verify_newc(path,rows):
    digest=hashlib.sha256()
    with path.open("rb") as stream:
        def read(n):
            data=stream.read(n)
            if len(data)!=n:
                raise ValueError("Truncated generated archive")
            digest.update(data)
            return data
        for i,(name,mode,data) in enumerate(rows,1):
            raw=read(110)
            if raw[:6]!=b"070701":
                raise ValueError("Invalid generated newc magic")
            h=[int(raw[6+j*8:14+j*8],16) for j in range(13)]
            if h!=[i,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(data),0,0,0,0,len(name)+1,0]:
                raise ValueError("Generated newc metadata mismatch")
            if read(h[11])!=name.encode("ascii")+b"\0" or any(read((-stream.tell())%4)):
                raise ValueError("Generated newc name or padding mismatch")
            if read(len(data))!=data or any(read((-stream.tell())%4)):
                raise ValueError("Generated newc data or padding mismatch")
        if stream.read(1):
            raise ValueError("Unexpected generated archive tail")
    return digest.hexdigest()

def prepare(guest,scratch,result):
    members=manifest(result)
    payload=snapshots(guest,members)
    rows=archive_entries(members,payload)
    archive=scratch/"wear51-full-system-payload.cpio"
    write_newc(archive,rows)
    digest=verify_newc(archive,rows)
    report={"status":"PRIVATE_FULL_SYSTEM_PAYLOAD_ONLY","members":members,
            "archive_sha256":digest,"archive_bytes":archive.stat().st_size,
            "member_count":len(members),"archive_entry_count":len(rows)-1,
            "linker_alias":ALIAS_TARGET,"arguments":result["connectivity_arguments"],
            "property_fixture_guest_path":PROPERTIES,"property_fixture_mount_required":True,
            "synthetic_linker_config":True,"pid1_included":False,"device_nodes_included":False,
            "full_system_executed":False,"android_boot_tested":False,"safe_to_flash":False}
    if os.environ.get("GALWEAR_WEAR51_SYSTEM_INPUT"):
        from r800_wear51_system_boot import experiment
        report["system_experiment"]=experiment(archive,report,scratch,
            Path(os.environ["GALWEAR_WEAR51_SYSTEM_INPUT"]))
    return report
