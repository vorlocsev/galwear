#!/usr/bin/env python3
"""Read original classpath fragments and class definitions; no VM changes.

Schema: AOSP packages/modules/common/proto/classpaths.proto.
Only a selected subset of partitions/APEXes is inspected.
"""
import hashlib
import io
import re
import struct
import zipfile

from r800_framework_inventory import ext4_member, classify, MAX_MEMBER
from r800_art_inventory import DEX_NAME, dex_inventory

MAX_FRAGMENT=65536
MAX_ENTRIES=128
MAX_CLASS_BYTES=128*1024**2
CLASSPATHS={1:"BOOTCLASSPATH",2:"SYSTEMSERVERCLASSPATH",
            3:"DEX2OATBOOTCLASSPATH",4:"STANDALONE_SYSTEMSERVER_JARS"}
JAR_PATH=re.compile(r"/(?:system/framework|apex/[A-Za-z0-9_.-]+/javalib)/[A-Za-z0-9_.-]+\.jar")
TARGETS=("Landroid/net/TrafficStats;","Landroid/os/Build;","Lcom/android/internal/os/RuntimeInit;")


def varint(raw,pos):
    value=0
    for shift in range(0,70,7):
        if pos>=len(raw):
            raise ValueError("Truncated protobuf varint")
        b=raw[pos]
        pos+=1
        if shift==63 and b>1:
            raise ValueError("Oversized protobuf varint")
        value|=(b&127)<<shift
        if b<128:
            return value,pos
    raise ValueError("Oversized protobuf varint")


def fields(raw):
    pos=0
    count=0
    while pos<len(raw):
        count+=1
        if count>MAX_ENTRIES*4:
            raise ValueError("Classpath protobuf field budget exceeded")
        tag,pos=varint(raw,pos)
        field,wire=tag>>3,tag&7
        if field==0:
            raise ValueError("Invalid protobuf field")
        if wire==0:
            value,pos=varint(raw,pos)
        elif wire==2:
            size,pos=varint(raw,pos)
            if size>len(raw)-pos:
                raise ValueError("Truncated protobuf field")
            value=raw[pos:pos+size]
            pos+=size
        else:
            raise ValueError("Unsupported classpath protobuf wire type")
        yield field,wire,value


def parse_fragment(raw,*,owner,boot):
    if not 0<len(raw)<=MAX_FRAGMENT:
        raise ValueError("Classpath fragment byte budget")
    entries=[]
    seen=set()
    for field,wire,body in fields(raw):
        if (field,wire)!=(1,2) or len(entries)>=MAX_ENTRIES:
            raise ValueError("Unexpected classpath fragment entry")
        row={}
        for key,kind,val in fields(body):
            if key not in (1,2,3,4) or key in row or kind!=(0 if key==2 else 2):
                raise ValueError("Unexpected or duplicate Jar field")
            row[key]=val if key==2 else val.decode("ascii")
        path=row.get(1,"")
        typ=row.get(2)
        if not JAR_PATH.fullmatch(path) or typ not in CLASSPATHS or (typ in (1,3))!=boot:
            raise ValueError("Invalid classpath Jar entry")
        if owner!="system" and not path.startswith("/apex/"+owner+"/javalib/"):
            raise ValueError("Classpath entry outside original APEX")
        if (typ,path) in seen:
            raise ValueError("Duplicate classpath entry")
        seen.add((typ,path))
        bounds=[row.get(n,"") for n in (3,4)]
        if any(v and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",v) for v in bounds):
            raise ValueError("Invalid SDK restriction")
        # Numeric restrictions are directly evaluable for Android 15/API35.
        # Preserve unresolved codename restrictions instead of guessing.
        eligible=None if any(v and not v.isdecimal() for v in bounds) else (
            (not bounds[0] or int(bounds[0])<=35) and (not bounds[1] or int(bounds[1])>=35))
        entries.append({"path":path,"classpath":CLASSPATHS[typ],
                        "min_sdk_version":bounds[0],"max_sdk_version":bounds[1],
                        "eligible_api35":eligible})
    return entries


def dex_defined_targets(raw):
    dex_inventory(raw)
    count,offset=struct.unpack_from("<II",raw,96)
    types,type_off=struct.unpack_from("<II",raw,64)
    strings,str_off=struct.unpack_from("<II",raw,56)
    found=[]
    needles={n.encode():n for n in TARGETS}
    for i in range(count):
        idx=struct.unpack_from("<I",raw,offset+32*i)[0]
        if idx>=types:
            raise ValueError("Class type index outside DEX")
        idx=struct.unpack_from("<I",raw,type_off+4*idx)[0]
        if idx>=strings:
            raise ValueError("Class string index outside DEX")
        start=struct.unpack_from("<I",raw,str_off+4*idx)[0]
        if start>=len(raw):
            raise ValueError("Class descriptor outside DEX")
        length,pos=varint(raw,start)
        if length in {len(n) for n in needles}:
            end=pos+length
            if end<len(raw) and raw[end]==0 and raw[pos:end] in needles:
                found.append(needles[raw[pos:end]])
    return sorted(set(found))


def jar_targets(raw,path):
    info=classify(path,raw,validate_dex=True,dex_budget=MAX_CLASS_BYTES)
    found={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for name in info["dex_entries"]:
            if not DEX_NAME.fullmatch(name):
                raise ValueError("Unexpected DEX member")
            for target in dex_defined_targets(archive.read(name)):
                found.setdefault(target,[]).append(name)
    return {"bytes":info["bytes"],"sha256":info["sha256"],
            "dex_entries":info["dex_entries"],"defined_targets":found,
            "bytecode_verified":False}


def audit_fragments(sources):
    fragments={}
    jars={}
    errors=[]
    # ART first, then System, then selected non-ART APEXes in lexical order.
    order=[m for m in ("com.android.art","system") if m in sources]
    order+=sorted(set(sources)-set(order))
    for module in order:
        tool,image,scratch=sources[module]
        prefix="/system" if module=="system" else ""
        for kind in ("bootclasspath","systemserverclasspath"):
            path=prefix+"/etc/classpaths/"+kind+".pb"
            key=module+":"+path
            try:
                raw=ext4_member(tool,image,path,MAX_FRAGMENT,scratch)
                fragments[key]={"status":"NOT_FOUND"} if raw is None else {
                    "status":"ORIGINAL_FRAGMENT_PARSED","sha256":hashlib.sha256(raw).hexdigest(),
                    "bytes":len(raw),"entries":parse_fragment(raw,owner=module,boot=kind=="bootclasspath")}
            except (OSError,ValueError,RuntimeError) as exc:
                fragments[key]={"status":"REVIEW_REQUIRED","reason":str(exc)}
                errors.append(key)
    # Inspect class definitions in the original framework and candidate
    # connectivity JARs, not just string references. Do not execute them.
    candidates=["/system/framework/framework.jar"]
    candidates += [row["path"] for f in fragments.values() for row in f.get("entries",[])
                   if row["classpath"]=="BOOTCLASSPATH" and row["eligible_api35"] is not False
                   and row["path"].startswith("/apex/com.android.tethering/")]
    for path in dict.fromkeys(candidates):
        module="system" if path.startswith("/system/") else path.split("/")[2]
        if module not in sources:
            continue
        tool,image,scratch=sources[module]
        member=path if module=="system" else "/"+"/".join(path.split("/")[3:])
        try:
            raw=ext4_member(tool,image,member,MAX_MEMBER,scratch)
            if raw is None:
                raise ValueError("Original classpath JAR missing")
            jars[path]={"status":"ORIGINAL_CLASS_DEFINITIONS_ONLY",**jar_targets(raw,path)}
        except (OSError,ValueError,RuntimeError,zipfile.BadZipFile) as exc:
            jars[path]={"status":"REVIEW_REQUIRED","reason":str(exc)}
            errors.append(path)
    return {"status":"SELECTED_CLASSPATH_FRAGMENTS_ONLY" if not errors else "REVIEW_REQUIRED",
            "fragments":fragments,"selected_jar_classes":jars,"errors":errors,
            "fragment_order":order,"full_device_boot_classpath_verified":False,
            "missing_runtime_class_identified":False,"safe_to_flash":False}
