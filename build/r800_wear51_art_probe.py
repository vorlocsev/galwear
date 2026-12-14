#!/usr/bin/env python3
"""Isolated original ARM32 dex2oat startup, not ART/Android boot acceptance."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import select
import socket
import signal
import struct
import tempfile
import time

from r800_framework_inventory import ext4_member, MAX_MEMBER, classify
from r800_wear51_art_dependencies import MAX_BYTES, MAX_OBJECTS, NAME, ZYGOTE_ROOT, ZYGOTE_MAX_OBJECTS, ZYGOTE_MAX_BYTES, APP_TOOL_LOADS, RUNTIME_LOADS, APP_BOOT_JNI, TETHERING_JNI

PREFIX={"art":"/apex/com.android.art","runtime":"/apex/com.android.runtime",
        "statsd":"/apex/com.android.os.statsd","i18n":"/apex/com.android.i18n",
        "neuralnetworks":"/apex/com.android.neuralnetworks","tethering":"/apex/com.android.tethering","system":""}
LINKER="runtime:/bin/linker"
SERVICE_MANAGER="system:/system/bin/servicemanager"
DEX="art:/bin/dex2oat32"
VM="art:/bin/dalvikvm32"
STUB="system:/system/lib/ld-android.so"
LIMIT=2*1024**2
APP_PROPERTY_FSIZE_LIMIT=64*1024**2
PROPERTY_CASES=("app-process-properties","app-process-properties-fsize","app-process-framework","app-process-framework-version","app-process-connectivity","app-process-connectivity-jni")
TETHERING_JARS=tuple("/apex/com.android.tethering/javalib/"+n for n in (
    "framework-connectivity.jar","framework-connectivity-t.jar","framework-tethering.jar"))
APP_FRAMEWORK_JAR="/system/framework/framework.jar"
TAIL=16384
LOG_LIMIT=1024*1024
LOG_RECORDS=512
INVALID_OPTION="--galwear-unknown-argument-probe"
USAGE_ERROR="See log for usage error information"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def guest_path(key):
    label,path=key.split(":",1)
    if label not in PREFIX:
        raise ValueError("Unexpected provider label")
    if key in (LINKER,DEX,VM,ZYGOTE_ROOT,SERVICE_MANAGER):
        return PREFIX[label]+path
    directory,name=path.rsplit("/",1)
    allowed={"art":{"/lib"},"statsd":{"/lib"},"i18n":{"/lib"},"neuralnetworks":{"/lib"},"tethering":{"/lib"},
             "runtime":{"/lib","/lib/bionic"},
             "system":{"/system/lib"}}
    if directory not in allowed[label] or not NAME.fullmatch(name) or not name.endswith(".so"):
        raise ValueError("Unexpected provider path")
    return PREFIX[label]+path


def config(objects, *, vm_oat=False, public_preloads=()):
    names={label:set() for label in PREFIX}
    for key,row in objects.items():
        guest_path(key)
        name=row["soname"]
        if key in (DEX,VM,STUB):
            continue
        if not isinstance(name,str) or not NAME.fullmatch(name):
            raise ValueError("Unexpected provider SONAME")
        names[key.split(":",1)[0]].add(name)
    if not {"libc.so","libm.so","libdl.so","ld-android.so"}<=names["runtime"]:
        raise ValueError("Missing selected Bionic provider")
    if names["tethering"]:
        raise ValueError("Tethering is restricted to the separate app tool namespace")
    if not {"libstatspull.so","libstatssocket.so"}<=names["statsd"]:
        raise ValueError("Missing selected StatsD provider")
    lines=["dir.art = /apex/com.android.art/bin","[art]",
           "additional.namespaces = runtime,statsd,system"]
    paths={"default":"/apex/com.android.art/lib",
           "runtime":"/apex/com.android.runtime/lib/bionic:/apex/com.android.runtime/lib",
           "statsd":"/apex/com.android.os.statsd/lib","system":"/system/lib"}
    links={"default":("runtime","statsd","system"),"runtime":(),
           "statsd":("runtime","system"),"system":("runtime",)}
    # Keep baseline ART namespace unchanged unless original ICU objects are staged.
    if names["i18n"]:
        lines[2]+=",i18n"
        paths["i18n"]="/apex/com.android.i18n/lib"
        links["default"]+=("i18n",)
        links["i18n"]=("runtime","system")
    if names["neuralnetworks"]:
        lines[2]+=",neuralnetworks"
        paths["neuralnetworks"]="/apex/com.android.neuralnetworks/lib"
        links["default"]+=("neuralnetworks",)
        links["neuralnetworks"]=("runtime","system")
    # VM-only cross-APEX System imports. In run 46179354127 the original
    # libharfbuzz_ng.so needed libicu.so from i18n. Build an explicit
    # allowlist from staged DT_NEEDED records, not a global search path.
    overrides={}
    public_preloads=tuple(public_preloads)
    if public_preloads and not vm_oat:
        raise ValueError("Public preload imports require VM configuration")
    if len(public_preloads)>128 or len(set(public_preloads))!=len(public_preloads) or any(
            not NAME.fullmatch(n) or not n.startswith("lib") or not n.endswith(".so")
            for n in public_preloads):
        raise ValueError("Invalid public preload import list")
    if vm_oat:
        system_needed={n for key,row in objects.items()
                       if key.startswith("system:") and key!=STUB
                       for n in row.get("needed",())}
        # NativeLoader also requests public SONAMEs directly in System.
        external=(system_needed | set(public_preloads))-names["system"]-names["runtime"]
        targets=("i18n","neuralnetworks","statsd")
        for dst in targets:
            eligible={n for n in external & names[dst]
                      if sum(n in names[p] for p in targets)==1
                      and n not in names["art"]}
            if eligible:
                links["system"]+=(dst,)
                overrides[("system",dst)]=eligible
        # The ART APEX is represented by the default namespace in this
        # synthetic config. NativeLoader preloads public libnativehelper.so
        # from System (run 46180315773). Export only requested, unique ART
        # public SONAMEs; do not expose private ART dependencies.
        art_public={n for n in set(public_preloads) & external & names["art"]
                    if not any(n in names[p] for p in targets)}
        if art_public:
            links["system"]+=("default",)
            overrides[("system","default")]=art_public
        # APEX peers need their own direct links: Android linker namespace
        # links are not transitive. NNAPI -> StatsD was observed in run
        # 46180787147. Only import DT_NEEDED SONAMEs with a unique provider
        # among staged namespaces; preserve existing local/runtime/System
        # resolution and do not expose additional private ART libraries.
        for src in targets:
            if src not in paths:
                continue
            needed={n for key,row in objects.items()
                    if key.startswith(src+":")
                    for n in row.get("needed",())}
            missing=needed-names[src]-names["runtime"]-names["system"]
            for dst in targets:
                if dst==src or dst not in paths or dst in links[src]:
                    continue
                eligible={n for n in missing & names[dst]
                          if sum(n in names[p] for p in targets)==1
                          and n not in names["art"]}
                if eligible:
                    links[src]+=(dst,)
                    overrides[(src,dst)]=eligible
        # NativeLoader resolves boot-classpath APEX callers via the exported
        # com_android_art name (run 46181336192). Keep existing ART ownership
        # in default; a forwarding namespace with no actual search directory
        # avoids loading another copy of libart/libjavacore into a second
        # independent namespace. Only the selected boot JNI libraries and
        # nativehelper can be requested directly through this facade.
        boot_jni=names["art"] & {"libjavacore.so","libopenjdk.so",
                                 "libopenjdkjvm.so","libandroidio.so","libnativehelper.so"}
        # The observed core-oj.jar request can be served by original ART
        # or i18n, but never by an arbitrary or duplicate provider.
        icu_jni="libicu_jni.so"
        icu_providers=[p for p in names if icu_jni in names[p]]
        if icu_providers==["art"]:
            boot_jni.add(icu_jni)
        if boot_jni:
            lines[2]+=",com_android_art"
            paths["com_android_art"]="/apex/com.android.art/.galwear-no-local-search"
            links["com_android_art"]=("default",)
            overrides[("com_android_art","default")]=boot_jni
            if icu_providers==["i18n"]:
                links["com_android_art"]+=("i18n",)
                overrides[("com_android_art","i18n")]={icu_jni}
                # Allow the original ICU JNI dependency on nativehelper
                # only if its ELF explicitly requests the unique ART copy.
                helper="libnativehelper.so"
                if (helper in objects["i18n:/lib/libicu_jni.so"].get("needed",())
                        and helper in names["art"]
                        and all(helper not in names[p] for p in names if p!="art")):
                    links["i18n"]+=("default",)
                    overrides[("i18n","default")]={helper}
    for ns,path in paths.items():
        p="namespace."+ns
        lines.extend([p+".isolated = true",p+".search.paths = "+path])
        if ns=="com_android_art":
            lines.append(p+".visible = true")
        if ns=="system" and vm_oat:
            # Original ART uses android_get_exported_namespace("system")
            # for boot OAT outside ART APEX (observed in run 46177117834).
            # Only the sandbox private verified boot artifact directory is permitted.
            lines.extend([p+".visible = true",p+".permitted.paths = /data/arm"])
        if links[ns]:
            lines.append(p+".links = "+",".join(links[ns]))
            for dst in links[ns]:
                allowed_names=overrides.get((ns,dst),names["art" if dst=="default" else dst])
                lines.append(p+".link."+dst+".shared_libs = "+":".join(sorted(allowed_names)))
    return "\n".join(lines)+"\n"


def zygote_config(objects,*,app_tool=False,public_preloads=(),boot_jni=False,connectivity_jni=False,service_manager=False):
    """Separate synthetic System-default linker section; no process launch."""
    if service_manager:
        if SERVICE_MANAGER not in objects or ZYGOTE_ROOT in objects or app_tool or public_preloads or boot_jni or connectivity_jni:
            raise ValueError("ServiceManager requires separate static root")
    elif SERVICE_MANAGER in objects:
        raise ValueError("ServiceManager excluded from baseline app_process graph")
    names={label:set() for label in PREFIX}
    for key,row in objects.items():
        guest_path(key)
        if key in (ZYGOTE_ROOT,STUB) or (service_manager and key==SERVICE_MANAGER):
            continue
        name=row["soname"]
        if not isinstance(name,str) or not NAME.fullmatch(name):
            raise ValueError("Invalid Zygote provider SONAME")
        names[key.split(":",1)[0]].add(name)
    if not {"libc.so","libm.so","libdl.so","ld-android.so"}<=names["runtime"]:
        raise ValueError("Missing selected Bionic provider")
    paths={"system":"/system/lib","runtime":"/apex/com.android.runtime/lib/bionic:/apex/com.android.runtime/lib",
           "art":"/apex/com.android.art/lib","statsd":"/apex/com.android.os.statsd/lib",
           "i18n":"/apex/com.android.i18n/lib","neuralnetworks":"/apex/com.android.neuralnetworks/lib",
           "tethering":"/apex/com.android.tethering/lib"}
    active=[p for p in paths if names[p]]
    if connectivity_jni:
        if not app_tool or not boot_jni or TETHERING_JNI not in objects:
            raise ValueError("Original scoped Tethering JNI root required")
    elif names["tethering"]:
        raise ValueError("Tethering ELF not allowed in baseline app tool")
    alias=lambda p:{"system":"default","tethering":"com_android_tethering"}.get(p,p)
    lines=["dir.system = /system/bin","[system]",
           "additional.namespaces = "+",".join(alias(p) for p in active if p!="system")]
    public_preloads=tuple(public_preloads)
    if (public_preloads or boot_jni) and not app_tool:
        raise ValueError("Public preload facade requires app tool")
    if len(public_preloads)>128 or len(set(public_preloads))!=len(public_preloads) or any(
            not NAME.fullmatch(n) or not n.startswith("lib") or not n.endswith(".so")
            for n in public_preloads):
        raise ValueError("Invalid app tool public preload list")
    for src in active:
        prefix="namespace."+alias(src)
        lines.extend([prefix+".isolated = true",prefix+".search.paths = "+paths[src]])
        if src=="tethering":
            lines.append(prefix+".visible = true")
        needed={n for key,row in objects.items() if key.startswith(src+":") and key!=STUB
                for n in row.get("needed",())}
        if app_tool:
            for consumer,loads in {**RUNTIME_LOADS,**APP_TOOL_LOADS}.items():
                if consumer in objects and consumer.startswith(src+":"):
                    needed.update(loads)
            if src=="system":
                needed.update(public_preloads)
        # Preserve local providers and prefer original Bionic for its own SONAMEs.
        remaining=needed-names[src]
        imports={}
        for dst in ("runtime","system"):
            if dst!=src and dst in active:
                eligible=remaining & names[dst]
                if eligible:
                    imports[dst]=eligible
                    remaining-=eligible
        peers=[p for p in active if p not in (src,"runtime","system")]
        for dst in peers:
            eligible={n for n in remaining & names[dst] if sum(n in names[p] for p in peers)==1}
            if eligible:
                imports[dst]=eligible
        if imports:
            lines.append(prefix+".links = "+",".join(alias(p) for p in imports))
            for dst,eligible in imports.items():
                lines.append(prefix+".link."+alias(dst)+".shared_libs = "+":".join(sorted(eligible)))
    if public_preloads:
        # NativeLoader explicitly asks for exported "system" (46188541619).
        # Default already owns System. A searchless facade forwards the exact
        # original preload list directly to each owning namespace; no second
        # System library search and no transitive-link assumption.
        imports={}
        for name in public_preloads:
            if name in names["system"]:
                owner="system"
            elif name in names["runtime"]:
                owner="runtime"
            else:
                providers=[p for p in active if p not in ("system","runtime") and name in names[p]]
                if len(providers)!=1:
                    raise ValueError("Public preload provider missing or ambiguous: "+name)
                owner=providers[0]
            imports.setdefault(owner,set()).add(name)
        lines[2]+=",system"
        lines.extend(["namespace.system.isolated = true",
                      "namespace.system.visible = true",
                      "namespace.system.search.paths = /system/.galwear-no-local-search",
                      "namespace.system.links = "+",".join(alias(p) for p in imports)])
        for dst,eligible in imports.items():
            lines.append("namespace.system.link."+alias(dst)+".shared_libs = "+":".join(sorted(eligible)))
    if boot_jni:
        # The ART namespace owns ART ELF objects. Expose a forwarding-only
        # APEX name for original boot JNI callers, rather than a second
        # search path that could create another ART instance.
        jni=set(APP_BOOT_JNI)|{"libnativehelper.so"}
        if not jni<=names["art"]:
            raise ValueError("Missing selected ART boot JNI libraries")
        icu_providers=[p for p in active if "libicu_jni.so" in names[p]]
        if len(icu_providers)!=1 or icu_providers[0] not in ("art","i18n"):
            raise ValueError("Missing or ambiguous ICU JNI provider")
        icu=icu_providers[0]
        if icu=="art":
            jni.add("libicu_jni.so")
        lines[2]+=",com_android_art"
        lines.extend(["namespace.com_android_art.isolated = true",
                      "namespace.com_android_art.visible = true",
                      "namespace.com_android_art.search.paths = /apex/com.android.art/.galwear-no-local-search",
                      "namespace.com_android_art.links = art"+(",i18n" if icu=="i18n" else ""),
                      "namespace.com_android_art.link.art.shared_libs = "+":".join(sorted(jni))])
        if icu=="i18n":
            lines.append("namespace.com_android_art.link.i18n.shared_libs = libicu_jni.so")
    return "\n".join(lines)+"\n"


APP_VERSION_KEYS=frozenset({"ro.build.version.all_codenames","ro.build.version.codename",
    "ro.build.version.release","ro.build.version.release_or_codename","ro.build.version.sdk",
    "ro.build.version.preview_sdk","ro.build.version.security_patch","ro.build.id"})
APP_PROPERTY_KEYS=APP_VERSION_KEYS | frozenset({"ro.product.cpu.abi","ro.product.cpu.abilist",
    "ro.product.cpu.abilist32","ro.product.cpu.abilist64","ro.dalvik.vm.native.bridge",
    "ro.system.product.cpu.abilist","ro.system.product.cpu.abilist32","ro.system.product.cpu.abilist64",
    "ro.product.system.cpu.abilist","ro.product.system.cpu.abilist32","ro.product.system.cpu.abilist64"})
APP_PROPERTY_PATHS=("/system/build.prop","/default.prop","/prop.default","/system/etc/prop.default")
APP_PROPERTY_LIMIT=1024*1024


def app_property_literals(sources):
    """Observe bounded original System literals; never derive effective properties."""
    tool,image,workspace=sources["system"]
    members={}
    records=[]
    for path in APP_PROPERTY_PATHS:
        raw=ext4_member(tool,image,path,APP_PROPERTY_LIMIT,workspace)
        if raw is None:
            continue
        members[path]={"sha256":sha(raw),"bytes":len(raw)}
        for number,line in enumerate(raw.decode("utf-8").splitlines(),1):
            if line.lstrip().startswith("#"):
                continue
            key,sep,value=line.partition("=")
            key,value=key.strip(),value.strip()
            if not sep or key not in APP_PROPERTY_KEYS:
                continue
            if len(value)>512 or (value and not value.isprintable()):
                raise ValueError("Invalid selected property literal: "+key)
            records.append({"path":path,"line":number,"key":key,"value":value})
    values={}
    for row in records:
        values.setdefault(row["key"],set()).add(row["value"])
    return {"status":"SYSTEM_PROPERTY_LITERALS_ONLY","members":members,"records":records,
            "unique_values":{k:next(iter(v)) for k,v in sorted(values.items()) if len(v)==1},
            "conflicts":sorted(k for k,v in values.items() if len(v)>1),
            "effective_properties_verified":False,"property_area_initialized":False}


PROPERTY_FIXTURE="/data/galwear-property-area"
VERSION_PROPERTY_FIXTURE="/data/galwear-version-property-area"
PROPERTY_AREA_BYTES=128*1024


def selected_system_property_fixture(report):
    """System-only recovery-like ABI derivation, not full donor boot defaults.

    AOSP init/property_service.cpp property_initialize_ro_cpu_abilist:
    product, odm, vendor, system precedence. Only System is available here.
    Never claim that this subset establishes the effective device properties.
    """
    if report["status"]!="SYSTEM_PROPERTY_LITERALS_ONLY" or report["conflicts"]:
        raise ValueError("Unambiguous original System properties required")
    values=report["unique_values"]
    keys=("ro.system.product.cpu.abilist32","ro.system.product.cpu.abilist64",
          "ro.dalvik.vm.native.bridge")
    if not all(k in values for k in keys):
        raise ValueError("Missing selected System property")
    arm,other,bridge=(values[k] for k in keys)
    if (not arm or not set(arm.split(","))<={"armeabi-v7a","armeabi"}
            or "armeabi-v7a" not in arm.split(",") or other!="" or bridge!="0"):
        raise ValueError("Unexpected original ARM32-only ABI properties")
    chosen={"ro.product.cpu.abilist":arm,"ro.product.cpu.abilist32":arm,
            "ro.product.cpu.abilist64":other,"ro.dalvik.vm.native.bridge":bridge}
    for key,value in chosen.items():
        if key in values and values[key]!=value:
            raise ValueError("Conflicting explicit ABI property: "+key)
    return chosen


def selected_framework_property_fixture(report):
    """Preserve donor System literals; no synthesized version or codename.

    AOSP android-15.0.0_r1 Build.VERSION indexes ALL_CODENAMES[0].
    CI 46190678540 reached RuntimeInit.main, then failed at Build.java:529.
    """
    chosen=selected_system_property_fixture(report)
    values=report["unique_values"]
    required={"ro.build.version.all_codenames","ro.build.version.codename",
              "ro.build.version.release","ro.build.version.sdk"}
    if not required<=values.keys() or any(not values[k] for k in required):
        raise ValueError("Missing original System version literals")
    if (values["ro.build.version.all_codenames"]!="REL" or values["ro.build.version.codename"]!="REL"
            or values["ro.build.version.sdk"]!="35" or values["ro.build.version.release"]!="15"):
        raise ValueError("Unexpected original Android 15 release properties")
    chosen.update({k:values[k] for k in APP_VERSION_KEYS if k in values})
    return chosen


def needs_framework_version(case):
    messages="\n".join(row["message"] for row in case["logdw_records"])
    return (case["status"]=="REVIEW_REQUIRED" and case["exit_code"]==134 and
            case["timeout"] is False and case["output_capped"] is False and
            "android/os/Build$VERSION" in messages and
            "ArrayIndexOutOfBoundsException: length=0; index=0" in messages and
            "RuntimeInit.getDefaultUserAgent" in messages)


def legacy_readonly_property_area(values):
    """Construct a finite single-file, read-only Bionic compatibility fixture.

    Layout: AOSP prop_area.h (247aa6fb1eed95e80a1566e5f9652a2693a6dfbb),
    prop_info.h and prop_area.cpp. No serialized contexts, writes or service.
    """
    if not 1<=len(values)<=16:
        raise ValueError("Property fixture count outside budget")
    data=bytearray(20+92) # root node and reserved dirty-value backup
    def allocate(raw):
        offset=len(data)
        data.extend(raw)
        data.extend(b"\0"*((-len(data))%4))
        if len(data)>PROPERTY_AREA_BYTES-128:
            raise ValueError("Property fixture byte budget exceeded")
        return offset
    def get(offset):
        return struct.unpack_from("<I",data,offset)[0]
    def put(offset,value):
        struct.pack_into("<I",data,offset,value)
    for name,value in sorted(values.items()):
        if not re.fullmatch(r"ro\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+",name) or len(name)>128:
            raise ValueError("Only bounded read-only property names supported")
        if not isinstance(value,str) or not value.isascii() or len(value)>91 or (value and not value.isprintable()):
            raise ValueError("Unsupported short property value")
        parent=0
        for token in name.encode().split(b"."):
            link=parent+16
            while get(link):
                node=get(link)
                length=get(node)
                existing=bytes(data[node+20:node+20+length])
                if token==existing:
                    break
                link=node+(8 if (len(token),token)<(length,existing) else 12)
            else:
                node=allocate(struct.pack("<5I",len(token),0,0,0,0)+token+b"\0")
                put(link,node)
            parent=node
        if get(parent+4):
            raise ValueError("Duplicate property node")
        raw=value.encode()
        info=struct.pack("<I",len(raw)<<24)+raw.ljust(92,b"\0")+name.encode()+b"\0"
        put(parent+4,allocate(info))
    header=struct.pack("<4I",len(data),len(values),0x504f5250,0xfc6ed0ab)+bytes(112)
    return (header+data).ljust(PROPERTY_AREA_BYTES,b"\0")


def app_classpath(*,framework=False,connectivity=False):
    from r800_wear51_art_boot_probe import boot_classpath
    if connectivity and not framework:
        raise ValueError("Connectivity experiment requires framework")
    return boot_classpath(include_icu=True)+([APP_FRAMEWORK_JAR] if framework else [])+(
        list(TETHERING_JARS) if connectivity else [])


def needs_connectivity(case):
    messages="\n".join(row["message"] for row in case["logdw_records"])
    return (case["status"]=="REVIEW_REQUIRED" and case["exit_code"]==134 and
            case["timeout"] is False and case["output_capped"] is False and
            "NoClassDefFoundError: Class not found using the boot class loader" in messages
            and "FATAL EXCEPTION: main" in messages)


def needs_connectivity_jni(case):
    return (case["status"]=="REVIEW_REQUIRED" and case["exit_code"]==134 and
            case["timeout"] is False and case["output_capped"] is False and
            "Error finding ns com_android_tethering for APEX location /apex/com.android.tethering/javalib/framework-connectivity-t.jar" in case["stderr_tail"])


def stage_connectivity_elf(sources,graph,guest,staged):
    """Keep earlier original objects unchanged while adding a bounded closure."""
    if graph["review"] or any(not e["eligible_candidates"] for e in graph["edges"]) or TETHERING_JNI not in graph["objects"]:
        raise ValueError("Connectivity JNI dependency closure requires review")
    staged=dict(staged)
    total=0
    for key,row in sorted(graph["objects"].items()):
        if key==STUB:
            continue
        total+=row["bytes"]
        if total>ZYGOTE_MAX_BYTES:
            raise ValueError("Connectivity JNI staging budget exceeded")
        rel=guest_path(key)
        target=guest/rel.lstrip("/")
        if rel in staged:
            if target.is_symlink() or staged[rel]!=row["sha256"] or sha(target.read_bytes())!=row["sha256"]:
                raise ValueError("Baseline ELF changed: "+key)
            continue
        label,path=key.split(":",1)
        tool,image,workspace=sources[label]
        raw=ext4_member(tool,image,path,MAX_MEMBER,workspace)
        if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
            raise ValueError("Connectivity ELF digest mismatch: "+key)
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o444)
        staged[rel]=row["sha256"]
    return staged


def stage_app_connectivity(cp_sources,inventory,guest):
    """Add the exact observed tethering fragment, preserving original JAR order."""
    from r800_wear51_classpath import jar_targets, MAX_FRAGMENT
    if inventory["status"]!="SELECTED_CLASSPATH_FRAGMENTS_ONLY":
        raise ValueError("Verified selected classpath inventory required")
    owner="com.android.tethering"
    if inventory["tethering_apex"]["status"]!="ORIGINAL_TETHERING_APEX_STATIC_ONLY":
        raise ValueError("Original tethering APEX required")
    fragment=inventory["fragments"][owner+":/etc/classpaths/bootclasspath.pb"]
    if fragment["status"]!="ORIGINAL_FRAGMENT_PARSED" or tuple(
            r["path"] for r in fragment["entries"] if r["classpath"]=="BOOTCLASSPATH"
            and r["eligible_api35"] is True)!=TETHERING_JARS:
        raise ValueError("Unexpected original Tethering Boot Classpath")
    tool,image,workspace=cp_sources[owner]
    raw=ext4_member(tool,image,"/etc/classpaths/bootclasspath.pb",MAX_FRAGMENT,workspace)
    if raw is None or sha(raw)!=fragment["sha256"]:
        raise ValueError("Original Tethering classpath fragment changed")
    rows={}
    total=0
    for path in TETHERING_JARS:
        expected=inventory["selected_jar_classes"][path]
        if expected["status"]!="ORIGINAL_CLASS_DEFINITIONS_ONLY":
            raise ValueError("Original connectivity JAR evidence missing")
        raw=ext4_member(tool,image,"/javalib/"+path.rsplit("/",1)[1],MAX_MEMBER,workspace)
        if raw is None or len(raw)!=expected["bytes"] or sha(raw)!=expected["sha256"]:
            raise ValueError("Original connectivity JAR changed: "+path)
        total+=len(raw)
        if total>32*1024**2:
            raise ValueError("Connectivity JAR staging budget exceeded")
        observed=jar_targets(raw,path)
        if observed!={k:v for k,v in expected.items() if k!="status"}:
            raise ValueError("Connectivity JAR class evidence changed")
        target=guest/path.lstrip("/")
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o444)
        rows[path]=observed
    if "Landroid/net/TrafficStats;" not in rows[TETHERING_JARS[1]]["defined_targets"]:
        raise ValueError("Original TrafficStats definition not observed")
    return {"status":"ORIGINAL_TETHERING_BOOT_FRAGMENT_ONLY","members":rows,
            "fragment_sha256":fragment["sha256"],"full_device_boot_classpath_verified":False,
            "missing_runtime_class_identified":False}


def stage_app_framework(sources,guest):
    """Stage only original framework.jar, never a reconstructed class stub."""
    tool,image,workspace=sources["system"]
    raw=ext4_member(tool,image,APP_FRAMEWORK_JAR,MAX_MEMBER,workspace)
    if raw is None:
        raise ValueError("Original framework.jar unavailable")
    info=classify(APP_FRAMEWORK_JAR,raw,validate_dex=True,dex_budget=128*1024**2)
    if info["kind"]!="JAR_DEX_HEADER_INVENTORY_ONLY" or not info["dex_entries"]:
        raise ValueError("Original framework.jar has no verified DEX headers")
    target=guest/APP_FRAMEWORK_JAR.lstrip("/")
    target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("xb") as stream:
        stream.write(raw)
    target.chmod(0o444)
    if sha(target.read_bytes())!=info["sha256"]:
        raise ValueError("Staged framework.jar digest mismatch")
    return {"status":"ORIGINAL_FRAMEWORK_JAR_ONLY","path":APP_FRAMEWORK_JAR,**info}


def needs_framework(case):
    return (case["status"]=="REVIEW_REQUIRED" and case["exit_code"]==134 and
            case["timeout"] is False and case["output_capped"] is False and
            "Unable to find class com/android/internal/os/ApplicationSharedMemory" in case["stderr_tail"])


def app_process_arguments(*,framework=False,connectivity=False):
    """Only the fixed synthetic class, never Zygote or System Server mode."""
    from r800_wear51_java_fixture import CLASS
    return [guest_path(ZYGOTE_ROOT),"-Xint",
            "-Xbootclasspath:"+":".join(app_classpath(framework=framework,connectivity=connectivity)),
            "-cp","/data/probe.dex","/system/bin",CLASS]


def app_process_tool(sources,guest,scratch,qemu,bwrap,staged,*,cp_sources=None,cp_inventory=None):
    result={"status":"REVIEW_REQUIRED","java_code_executed":False,
            "zygote_executed":False,"android_boot_tested":False,"safe_to_flash":False}
    try:
        from r800_wear51_art_boot_probe import stage
        from r800_wear51_vm_probe import (stage_icu_jar, stage_locale_data, stage_public_libraries,
                                         read_public_libraries, preload_names, icu_jni_root)
        from r800_wear51_java_fixture import build
        from r800_wear51_art_dependencies import audit
        try:
            result["property_literals"]=app_property_literals(sources)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            result["property_literals"]={"status":"REVIEW_REQUIRED","reason":str(exc),
                                         "effective_properties_verified":False,"property_area_initialized":False}
        # Independently extend the already passing static graph by observed
        # runtime dlopen edges. Keep the linker-list evidence immutable.
        public_raw=read_public_libraries(sources)
        preloads=preload_names(public_raw)
        result["public_preloads"]={"names":preloads,"sha256":sha(public_raw),"abi":"arm"}
        boot_roots=tuple("art:/lib/"+n for n in APP_BOOT_JNI)+(icu_jni_root(sources),)
        result["boot_jni_roots"]=list(boot_roots)
        graph=audit(sources,roots=(ZYGOTE_ROOT,),zygote=True,app_tool=True,
                    public_preloads=preloads,boot_jni_roots=boot_roots)
        result["dynamic_graph"]={"counts":graph["counts"],"review":graph["review"],
            "observed_dlopen":[e for e in graph["edges"] if e["kind"]=="OBSERVED_DLOPEN"],
            "unresolved":[e for e in graph["edges"] if not e["eligible_candidates"]]}
        if graph["review"] or result["dynamic_graph"]["unresolved"] or not set(boot_roots)<=set(graph["objects"]):
            raise ValueError("App tool dynamic dependency closure requires review")
        staged=dict(staged)
        objects=graph["objects"]
        total=0
        for key,row in sorted(objects.items()):
            if key==STUB:
                continue
            total+=row["bytes"]
            if total>ZYGOTE_MAX_BYTES:
                raise ValueError("App tool staging budget exceeded")
            rel=guest_path(key)
            target=guest/rel.lstrip("/")
            if rel in staged:
                if staged[rel]!=row["sha256"] or target.is_symlink() or sha(target.read_bytes())!=row["sha256"]:
                    raise ValueError("App tool baseline object changed: "+key)
                continue
            label,path=key.split(":",1)
            tool,image,workspace=sources[label]
            raw=ext4_member(tool,image,path,MAX_MEMBER,workspace)
            if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                raise ValueError("App tool object digest mismatch: "+key)
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open("xb") as stream:
                stream.write(raw)
            target.chmod(0o444)
            staged[rel]=row["sha256"]
        cfg=zygote_config(objects,app_tool=True,public_preloads=preloads,boot_jni=True)
        (guest/"linkerconfig/ld.config.txt").write_text(cfg)
        result["config_sha256"]=sha(cfg.encode())
        result["staged_sha256"]=staged
        jars=stage(sources,guest)
        result["art_jars"]=jars
        if jars["status"]!="SELECTED_ART_BOOT_JARS_ONLY":
            raise ValueError("Selected ART JARs not available")
        result["icu_jar"]=stage_icu_jar(sources,guest)
        result["locale_data"]=stage_locale_data(sources,guest)
        result["public_libraries"]=stage_public_libraries(sources,guest)
        if result["public_libraries"]["sha256"]!=result["public_preloads"]["sha256"]:
            raise ValueError("App tool original preload configuration changed")
        raw=build()
        target=guest/"data/probe.dex"
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o444)
        result["fixture_sha256"]=sha(raw)
        args=app_process_arguments()
        result["arguments"]=args
        case=run_case(qemu,bwrap,guest,scratch,"app-process-tool",args,staged)
        result["case"]=case
        if case["status"]=="APP_PROCESS_JAVA_MARKER_PASS":
            result.update(status="APP_PROCESS_TOOL_FIXTURE_ONLY",java_code_executed=True)
        else:
            # Separate diagnostic run; do not overwrite the original
            # no-property result or assert full Android property semantics.
            values=selected_system_property_fixture(result["property_literals"])
            area=legacy_readonly_property_area(values)
            target=guest/PROPERTY_FIXTURE.lstrip("/")
            with target.open("xb") as stream:
                stream.write(area)
            target.chmod(0o444)
            result["property_fixture"]={"status":"LEGACY_READ_ONLY_SYSTEM_SUBSET_ONLY",
                "values":values,"bytes":len(area),"sha256":sha(area),
                "guest_uid":0,"guest_gid":0,"capabilities_dropped":True,
                "property_service_started":False,"selinux_contexts_verified":False,
                "full_device_defaults_verified":False}
            result["property_case"]=run_case(qemu,bwrap,guest,scratch,"app-process-properties",args,staged)
            if sha(target.read_bytes())!=sha(area):
                raise ValueError("Read-only property fixture changed")
            final_case=result["property_case"]
            if should_compare_fsize(final_case):
                # CI 46189614586: exit 153, no captured output overflow.
                # Compare the same isolated inputs with only RLIMIT_FSIZE
                # changed; no new writable bind, no unlimited retry.
                result["property_fsize_case"]=run_case(qemu,bwrap,guest,scratch,
                    "app-process-properties-fsize",args,staged)
                if sha(target.read_bytes())!=sha(area):
                    raise ValueError("Read-only property fixture changed")
                final_case=result["property_fsize_case"]
            if final_case["status"]=="APP_PROCESS_JAVA_MARKER_PASS":
                result.update(status="APP_PROCESS_PROPERTY_FIXTURE_ONLY",java_code_executed=True)
            elif needs_framework(final_case):
                # The six-JAR ART runtime reached framework JNI registration
                # in 46190126592. Add exactly one original framework archive.
                result["framework_jar"]=stage_app_framework(sources,guest)
                framework_args=app_process_arguments(framework=True)
                result["framework_arguments"]=framework_args
                result["framework_case"]=run_case(qemu,bwrap,guest,scratch,
                    "app-process-framework",framework_args,staged)
                if sha(target.read_bytes())!=sha(area):
                    raise ValueError("Read-only property fixture changed")
                if sha((guest/APP_FRAMEWORK_JAR.lstrip("/")).read_bytes())!=result["framework_jar"]["sha256"]:
                    raise ValueError("Original framework archive changed")
                if result["framework_case"]["status"]=="APP_PROCESS_JAVA_MARKER_PASS":
                    result.update(status="APP_PROCESS_FRAMEWORK_FIXTURE_ONLY",java_code_executed=True)
                elif needs_framework_version(result["framework_case"]):
                    version_values=selected_framework_property_fixture(result["property_literals"])
                    version_area=legacy_readonly_property_area(version_values)
                    version_target=guest/VERSION_PROPERTY_FIXTURE.lstrip("/")
                    with version_target.open("xb") as stream:
                        stream.write(version_area)
                    version_target.chmod(0o444)
                    result["version_property_fixture"]={
                        **result["property_fixture"],"values":version_values,
                        "bytes":len(version_area),"sha256":sha(version_area),
                        "status":"LEGACY_READ_ONLY_SYSTEM_VERSION_SUBSET_ONLY"}
                    result["framework_version_case"]=run_case(qemu,bwrap,guest,scratch,
                        "app-process-framework-version",framework_args,staged)
                    if sha(version_target.read_bytes())!=sha(version_area) or sha(target.read_bytes())!=sha(area):
                        raise ValueError("Read-only property fixture changed")
                    if sha((guest/APP_FRAMEWORK_JAR.lstrip("/")).read_bytes())!=result["framework_jar"]["sha256"]:
                        raise ValueError("Original framework archive changed")
                    if result["framework_version_case"]["status"]=="APP_PROCESS_JAVA_MARKER_PASS":
                        result.update(status="APP_PROCESS_FRAMEWORK_VERSION_FIXTURE_ONLY",java_code_executed=True)
                    elif needs_connectivity(result["framework_version_case"]) and cp_sources is not None and cp_inventory is not None:
                        # TrafficStats is a source-supported candidate, not an
                        # identified exception descriptor (CI 46191880919).
                        result["connectivity_jar_evidence"]=stage_app_connectivity(cp_sources,cp_inventory,guest)
                        args=app_process_arguments(framework=True,connectivity=True)
                        result["connectivity_arguments"]=args
                        result["connectivity_case"]=run_case(qemu,bwrap,guest,scratch,
                            "app-process-connectivity",args,staged)
                        for path,row in result["connectivity_jar_evidence"]["members"].items():
                            if sha((guest/path.lstrip("/")).read_bytes())!=row["sha256"]:
                                raise ValueError("Original connectivity JAR changed after run")
                        if sha(version_target.read_bytes())!=sha(version_area) or sha(target.read_bytes())!=sha(area):
                            raise ValueError("Read-only property fixture changed")
                        if sha((guest/APP_FRAMEWORK_JAR.lstrip("/")).read_bytes())!=result["framework_jar"]["sha256"]:
                            raise ValueError("Original framework archive changed")
                        if result["connectivity_case"]["status"]=="APP_PROCESS_JAVA_MARKER_PASS":
                            result.update(status="APP_PROCESS_CONNECTIVITY_FIXTURE_ONLY",java_code_executed=True)
                        elif needs_connectivity_jni(result["connectivity_case"]):
                            jni_sources={**sources,"tethering":cp_sources["com.android.tethering"]}
                            jni_graph=audit(jni_sources,roots=(ZYGOTE_ROOT,),zygote=True,app_tool=True,
                                public_preloads=preloads,boot_jni_roots=boot_roots,connectivity_jni=True)
                            result["connectivity_jni_graph"]={"root":TETHERING_JNI,
                                "counts":jni_graph["counts"],"review":jni_graph["review"],
                                "unresolved":[e for e in jni_graph["edges"] if not e["eligible_candidates"]],
                                "root_elf":jni_graph["objects"].get(TETHERING_JNI)}
                            jni_staged=stage_connectivity_elf(jni_sources,jni_graph,guest,staged)
                            jni_cfg=zygote_config(jni_graph["objects"],app_tool=True,public_preloads=preloads,
                                                 boot_jni=True,connectivity_jni=True)
                            (guest/"linkerconfig/ld.config.txt").write_text(jni_cfg)
                            result["connectivity_jni_config_sha256"]=sha(jni_cfg.encode())
                            result["connectivity_jni_staged_sha256"]=jni_staged
                            result["connectivity_jni_case"]=run_case(qemu,bwrap,guest,scratch,
                                "app-process-connectivity-jni",args,jni_staged)
                            for path,digest in jni_staged.items():
                                if sha((guest/path.lstrip("/")).read_bytes())!=digest:
                                    raise ValueError("Original JNI experiment ELF changed")
                            for path,row in result["connectivity_jar_evidence"]["members"].items():
                                if sha((guest/path.lstrip("/")).read_bytes())!=row["sha256"]:
                                    raise ValueError("Original connectivity archive changed")
                            if sha(version_target.read_bytes())!=sha(version_area) or sha(target.read_bytes())!=sha(area):
                                raise ValueError("Read-only property fixture changed")
                            if sha((guest/APP_FRAMEWORK_JAR.lstrip("/")).read_bytes())!=result["framework_jar"]["sha256"]:
                                raise ValueError("Original framework archive changed")
                            if result["connectivity_jni_case"]["status"]=="APP_PROCESS_JAVA_MARKER_PASS":
                                result.update(status="APP_PROCESS_CONNECTIVITY_JNI_FIXTURE_ONLY",java_code_executed=True)
                            else:
                                from r800_wear51_system_payload import prepare, binder_boundary
                                if binder_boundary(result["connectivity_jni_case"]):
                                    result["full_system_payload"]=prepare(guest,scratch,result)
    except (OSError,ValueError,RuntimeError,KeyError,OverflowError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result


def zygote_linker_probe(sources,closure,scratch,qemu_compare,*,cp_sources=None,cp_inventory=None):
    result={"status":"REVIEW_REQUIRED","zygote_executed":False,
            "android_boot_tested":False,"safe_to_flash":False}
    try:
        if os.geteuid()==0 or closure["status"]!="APP_PROCESS32_STATIC_CANDIDATES_ONLY":
            raise ValueError("Verified static app_process32 graph and non-root runner required")
        graph=closure["graph"]
        objects=graph["objects"]
        if graph["review"] or closure["unresolved"] or not {ZYGOTE_ROOT,LINKER}<=set(objects) or len(objects)>ZYGOTE_MAX_OBJECTS:
            raise ValueError("Incomplete Zygote dependency inventory")
        work=Path(qemu_compare)
        qemu=work/"extracted/usr/bin/qemu-arm-static"
        meta=json.loads((work/"comparator.json").read_text())
        if qemu.is_symlink() or not qemu.is_file() or sha(qemu.read_bytes())!=meta["qemu_sha256"] or meta["host_install_performed"] is not False:
            raise ValueError("QEMU comparator provenance mismatch")
        if subprocess.check_output([str(qemu),"--version"],text=True,timeout=10).splitlines()[0]!=meta["qemu_version"] or not meta["qemu_version"].startswith("qemu-arm version 8.2.2"):
            raise ValueError("Unexpected QEMU comparator version")
        bwrap=shutil.which("bwrap")
        if not bwrap:
            raise ValueError("Sandbox unavailable")
        with tempfile.TemporaryDirectory(prefix="wear51-zygote-link-",dir=scratch) as tmp:
            private=Path(tmp)
            guest=private/"guest"
            for path in ("system/bin","system/lib","dev","proc","tmp","data","linkerconfig"):
                (guest/path).mkdir(parents=True,exist_ok=True)
            (guest/"qemu").touch()
            staged={}
            total=0
            for key,row in sorted(objects.items()):
                if key==STUB:
                    continue
                label,path=key.split(":",1)
                tool,image,workspace=sources[label]
                raw=ext4_member(tool,image,path,MAX_MEMBER,workspace)
                if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                    raise ValueError("Zygote object digest mismatch: "+key)
                total+=len(raw)
                if total>ZYGOTE_MAX_BYTES:
                    raise ValueError("Zygote staging budget exceeded")
                rel=guest_path(key)
                target=guest/rel.lstrip("/")
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(raw)
                target.chmod(0o555 if key in (ZYGOTE_ROOT,LINKER) else 0o444)
                staged[rel]=row["sha256"]
            (guest/"system/bin/linker").symlink_to("../../apex/com.android.runtime/bin/linker")
            cfg=zygote_config(objects)
            (guest/"linkerconfig/ld.config.txt").write_text(cfg)
            args=[guest_path(LINKER),"--list",guest_path(ZYGOTE_ROOT)]
            case=run_case(str(qemu),bwrap,guest,private,"zygote-linker-list",args,staged)
            result.update(case=case,arguments=args,config_sha256=sha(cfg.encode()),
                          synthetic_config=cfg,staged_sha256=staged,qemu_sha256=meta["qemu_sha256"])
            if sha(qemu.read_bytes())!=meta["qemu_sha256"]:
                raise ValueError("QEMU comparator changed")
            if case["status"]=="MARKER_PASS" and set(objects[ZYGOTE_ROOT]["needed"])<={p.rsplit("/",1)[-1] for p in case["resolved_paths"]}:
                result["status"]="APP_PROCESS32_LINKER_LIST_ONLY"
                result["app_process_tool"]=app_process_tool(sources,guest,private,str(qemu),bwrap,staged,
                    cp_sources=cp_sources,cp_inventory=cp_inventory)
                if sha(qemu.read_bytes())!=meta["qemu_sha256"]:
                    raise ValueError("QEMU comparator changed after tool experiment")
    except (OSError,ValueError,RuntimeError,KeyError,OverflowError,subprocess.SubprocessError) as exc:
        result.update(status="REVIEW_REQUIRED",reason=str(exc))
    return result


def limit_child(file_limit=LIMIT):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(file_limit,file_limit))


def decode_log_record(packet):
    # Android logdw datagrams: packed log ID, TID, timestamp (11 bytes),
    # followed by priority byte and NUL-terminated tag/message.
    if len(packet)<15 or packet[11] not in range(2,8):
        return None
    parts=packet[12:].split(b"\0",2)
    if len(parts)<3 or not parts[0] or len(parts[0])>256:
        return None
    return {"priority":packet[11],"tag":parts[0].decode("utf-8","replace"),
            "message":parts[1].decode("utf-8","replace")}


def evaluate_case(name,rc,out,err,records,timeout,capped,staged):
    logs="\n".join(r["message"] for r in records)
    combined=out+"\n"+err+"\n"+logs
    clean=not timeout and not capped and not re.search(
        r"CANNOT LINK EXECUTABLE|cannot locate symbol|uncaught target signal|fatal signal",
        combined,re.I)
    if name=="linker-list":
        resolved=re.findall(r"(?m)^\s*(\S+)\s+=>\s+(/\S+)\s+\(",out)
        paths={path for _,path in resolved}
        required={"/apex/com.android.art/lib/libart.so",
                  "/apex/com.android.art/lib/libc++.so",
                  "/system/lib/libc++.so",
                  "/apex/com.android.runtime/lib/bionic/libc.so",
                  "/apex/com.android.os.statsd/lib/libstatspull.so",
                  "/apex/com.android.os.statsd/lib/libstatssocket.so"}
        marker=(rc==0 and required<=paths<=set(staged) and all(
            path.rsplit("/",1)[-1]==name for name,path in resolved))
        status="MARKER_PASS" if clean and marker else "REVIEW_REQUIRED"
        return status,marker,sorted(paths)
    if name=="zygote-linker-list":
        resolved=re.findall(r"(?m)^\s*(\S+)\s+=>\s+(/\S+)\s+\(",out)
        paths={path for _,path in resolved}
        required={"/system/lib/libandroid_runtime.so","/system/lib/libbinder.so",
                  "/apex/com.android.runtime/lib/bionic/libc.so"}
        marker=(rc==0 and required<=paths<=set(staged) and
                all(path.rsplit("/",1)[-1]==soname for soname,path in resolved)
                and not re.search(r"=>\s*not found",combined,re.I))
        return ("MARKER_PASS" if clean and marker else "REVIEW_REQUIRED"),marker,sorted(paths)
    if name in ("apexd-bootstrap-linker-list","apexd-bootstrap-missing-libc"):
        from r800_wear51_property_intake import evaluate_init_linker
        return evaluate_init_linker(rc,out,err,records,timeout,capped,staged)
    if name=="init-bootstrap-linker-list":
        from r800_wear51_property_intake import evaluate_init_linker
        return evaluate_init_linker(rc,out,err,records,timeout,capped,staged)
    if name=="service-manager-linker-list":
        from r800_wear51_service_manager import evaluate_linker
        return evaluate_linker(rc,out,err,records,timeout,capped,staged)
    if name=="vm-linker-list":
        resolved=re.findall(r"(?m)^\s*(\S+)\s+=>\s+(/\S+)\s+\(",out)
        paths={path for _,path in resolved}
        required={"libnativehelper.so","libsigchain.so","libc.so"}
        marker=(rc==0 and bool(paths) and paths<=set(staged) and
                required<={path.rsplit("/",1)[-1] for path in paths} and
                all(path.rsplit("/",1)[-1]==soname for soname,path in resolved))
        return ("MARKER_PASS" if clean and marker else "REVIEW_REQUIRED"),marker,sorted(paths)
    if name in ("app-process-tool",*PROPERTY_CASES):
        from r800_wear51_java_fixture import MARKER
        marker=(rc==0 and out.splitlines()==[MARKER])
        clean=clean and not re.search(r"Runtime aborting|SIGSEGV|SIGABRT|Assertion.*failed",combined,re.I)
        return ("APP_PROCESS_JAVA_MARKER_PASS" if clean and marker else "REVIEW_REQUIRED"),marker,[]
    if name in ("vm-java","vm-missing-class"):
        from r800_wear51_java_fixture import MARKER, MISSING_CLASS
        if name=="vm-java":
            marker=rc==0 and out.splitlines()==[MARKER]
            status="JAVA_MARKER_PASS"
        else:
            marker=(rc==1 and MARKER not in combined and MISSING_CLASS in combined and
                    bool(re.search(r"ClassNotFoundException|Could not find class|NoClassDefFoundError",combined,re.I)))
            status="MISSING_CLASS_CONTROL_PASS"
        clean=clean and not re.search(r"Runtime aborting|SIGSEGV|SIGABRT|Assertion.*failed",combined,re.I)
        return (status if clean and marker else "REVIEW_REQUIRED"),marker,[]
    usage=bool(re.search(r"(?im)^\s*Usage:\s*dex2oat(?:\s|$)",combined))
    rejected=(rc==1 and USAGE_ERROR in err.splitlines())
    if name=="dex2oat-invalid":
        marker=rejected and usage and INVALID_OPTION in combined
    elif name=="dex2oat-help":
        marker=usage and (rc==0 or rejected)
    elif name=="dex2oat-noargs":
        marker=rejected and usage
    else:
        raise ValueError("Unexpected ART probe")
    return ("ARGUMENT_HANDLER_OBSERVED" if clean and marker else "REVIEW_REQUIRED"),marker,[]


def sandbox_command(qemu,bwrap,guest,logdir,args,boot_output=None,*,vm_data=False,app_tool=False,property_fixture=False,framework=False,version_properties=False,connectivity=False):
    # QEMU 6.2 implements /proc/self/{stat,cmdline,maps,auxv} using
    # mkstemp in TMPDIR (default /tmp), then unlinks the backing file.
    # A private tmpfs is required even for otherwise read-only probes.
    command=[bwrap,"--unshare-all","--die-with-parent","--new-session","--clearenv",
             "--ro-bind",str(guest),"/","--ro-bind",qemu,"/qemu","--dev","/dev",
             "--ro-bind",str(logdir),"/dev/socket","--proc","/proc",
             "--tmpfs","/tmp","--setenv","TMPDIR","/tmp","--chdir","/",
             "/qemu","-cpu","max","-L","/",
             "-E","ANDROID_ROOT=/system","-E","ANDROID_ART_ROOT=/apex/com.android.art",
             "-E","ANDROID_RUNTIME_ROOT=/apex/com.android.runtime",
             "-E","ANDROID_DATA=/data","-E","ANDROID_LOG_TAGS=*:v",*args]
    if connectivity and not (version_properties and framework and property_fixture and app_tool):
        raise ValueError("Connectivity requires isolated framework version properties")
    if version_properties and not (framework and property_fixture and app_tool):
        raise ValueError("Version properties restricted to framework experiment")
    if framework and (not app_tool or not property_fixture):
        raise ValueError("Framework experiment requires isolated property fixture")
    if property_fixture:
        if not app_tool or args!=app_process_arguments(framework=framework,connectivity=connectivity) or boot_output is not None:
            raise ValueError("Property fixture restricted to fixed app tool")
        target=guest/(VERSION_PROPERTY_FIXTURE if version_properties else PROPERTY_FIXTURE).lstrip("/")
        if target.is_symlink() or not target.is_file() or target.stat().st_size!=PROPERTY_AREA_BYTES or target.stat().st_mode & 0o222:
            raise ValueError("Expected private read-only property fixture")
        # Bionic rejects property areas not owned by UID/GID 0.
        # Map only the runner's user into its disposable user namespace;
        # drop all capabilities and bind the single immutable file after /dev.
        command[1:1]=["--uid","0","--gid","0","--cap-drop","ALL"]
        where=command.index("--proc")
        command[where:where]=["--ro-bind",str(target),"/dev/__properties__"]
    if app_tool:
        if args!=app_process_arguments(framework=framework,connectivity=connectivity) or boot_output is not None:
            raise ValueError("Only fixed non-Zygote app_process tool arguments permitted")
        where=command.index(args[0])
        command[where:where]=["-E","BOOTCLASSPATH="+":".join(app_classpath(framework=framework,connectivity=connectivity))]
        vm_data=True
    if vm_data:
        if boot_output is not None:
            raise ValueError("VM data roots are independent of compiler output")
        where=command.index(args[0])
        command[where:where]=["-E","ANDROID_I18N_ROOT=/apex/com.android.i18n",
                              "-E","ANDROID_TZDATA_ROOT=/apex/com.android.tzdata"]
    if boot_output is not None:
        where=command.index("--chdir")
        command[where:where]=["--bind",str(boot_output),"/data"]
    return command


def should_compare_fsize(case):
    return (case["status"]=="REVIEW_REQUIRED" and
            case["exit_code"] in (-signal.SIGXFSZ,128+signal.SIGXFSZ) and
            case["timeout"] is False and case["output_capped"] is False)


def case_file_limit(name,boot_output=None):
    if (name=="boot-image") != (boot_output is not None):
        raise ValueError("Explicit private output required only for boot image probe")
    if boot_output is not None:
        from r800_wear51_art_boot_probe import MAX_OUTPUT
        return MAX_OUTPUT
    return APP_PROPERTY_FSIZE_LIMIT if name in ("app-process-properties-fsize","app-process-framework","app-process-framework-version","app-process-connectivity","app-process-connectivity-jni") else LIMIT


def run_case(qemu,bwrap,guest,scratch,name,args,staged,*,boot_output=None):
    if (name=="boot-image") != (boot_output is not None):
        raise ValueError("Explicit private output required only for boot image probe")
    if name in ("apexd-bootstrap-linker-list","apexd-bootstrap-missing-libc") and args!=["/system/bin/bootstrap/linker","--list","/system/bin/apexd"]:
        raise ValueError("Only fixed original apexd linker-list command permitted")
    if name=="init-bootstrap-linker-list" and args!=["/system/bin/bootstrap/linker","--list","/system/bin/init"]:
        raise ValueError("Only fixed original init linker-list command permitted")
    if name=="service-manager-linker-list" and args!=[guest_path(LINKER),"--list",guest_path(SERVICE_MANAGER)]:
        raise ValueError("Only fixed ServiceManager linker-list command permitted")
    stdout=scratch/(name+".stdout")
    stderr=scratch/(name+".stderr")
    rc=None
    timed_out=False
    log_capped=False
    stream_capped=False
    packets=0
    received=0
    records=[]
    # A private, pathname-only AF_UNIX datagram sink. It never proxies
    # to the host logd and never supplies Android service responses.
    with tempfile.TemporaryDirectory(prefix="wear51-log-") as logdir:
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sink:
            sink.bind(str(Path(logdir)/"logdw"))
            sink.setblocking(False)
            command=sandbox_command(qemu,bwrap,guest,logdir,args,boot_output,
                                    vm_data=name in ("vm-java","vm-missing-class"),
                                    app_tool=name in ("app-process-tool",*PROPERTY_CASES),
                                    property_fixture=name in PROPERTY_CASES,
                                    framework=name in ("app-process-framework","app-process-framework-version","app-process-connectivity","app-process-connectivity-jni"),
                                    version_properties=name in ("app-process-framework-version","app-process-connectivity","app-process-connectivity-jni"),
                                    connectivity=name in ("app-process-connectivity","app-process-connectivity-jni"))
            file_limit=case_file_limit(name,boot_output)
            with stdout.open("xb") as out,stderr.open("xb") as err:
                proc=subprocess.Popen(command,stdout=out,stderr=err,
                                      preexec_fn=lambda:limit_child(file_limit))
                deadline=time.monotonic()+(120 if boot_output is not None else 30)
                try:
                    while True:
                        if any(p.stat().st_size>=LIMIT for p in (stdout,stderr)):
                            stream_capped=True
                            proc.kill()
                            break
                        if time.monotonic()>=deadline:
                            timed_out=True
                            proc.kill()
                            break
                        ready,_,_=select.select([sink],[],[],0.05)
                        if ready:
                            packet=sink.recv(65536)
                            packets+=1
                            received+=len(packet)
                            if received>LOG_LIMIT or packets>LOG_RECORDS:
                                log_capped=True
                                proc.kill()
                                break
                            record=decode_log_record(packet)
                            if record is not None:
                                records.append(record)
                        elif proc.poll() is not None:
                            break
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    rc=proc.wait(timeout=5)
    capped=log_capped or stream_capped or any(p.stat().st_size>=LIMIT for p in (stdout,stderr))
    def tail(path):
        with path.open("rb") as stream:
            limit=128*1024 if name in ("zygote-linker-list","service-manager-linker-list","init-bootstrap-linker-list","apexd-bootstrap-linker-list","apexd-bootstrap-missing-libc") else TAIL
            stream.seek(max(0,path.stat().st_size-limit))
            return stream.read(limit).decode("utf-8","replace")
    if name in ("zygote-linker-list","service-manager-linker-list","init-bootstrap-linker-list","apexd-bootstrap-linker-list","apexd-bootstrap-missing-libc") and any(p.stat().st_size>128*1024 for p in (stdout,stderr)):
        capped=True
    out,err=tail(stdout),tail(stderr)
    if boot_output is not None:
        from r800_wear51_art_boot_probe import inspect_outputs
        artifacts=inspect_outputs(boot_output)
        combined=out+"\n"+err+"\n"+"\n".join(r["message"] for r in records)
        marker=(rc==0 and not timed_out and not capped and
                not re.search(r"CANNOT LINK EXECUTABLE|uncaught target signal|Runtime aborting",combined,re.I)
                and not re.search(r"(?:couldn.t open|failed to load|error opening) /proc/self/",combined,re.I)
                and all(v["status"]=="HEADER_OBSERVED" for v in artifacts.values()))
        status="BOOT_OUTPUT_HEADERS_OBSERVED" if marker else "REVIEW_REQUIRED"
        paths=[]
    else:
        status,marker,paths=evaluate_case(name,rc,out,err,records,timed_out,capped,staged)
        artifacts={}
    return {"status":status,"exit_code":rc,"timeout":timed_out,
            "output_capped":capped,"stdout_tail":out,"stderr_tail":err,
            "file_size_limit_bytes":file_limit,"stdout_bytes":stdout.stat().st_size,
            "stderr_bytes":stderr.stat().st_size,"stream_limit_bytes":LIMIT,
            "marker_observed":bool(marker),"resolved_paths":paths,
            "logdw_packets":packets,"logdw_bytes":received,
            "logdw_records":records,"logd_service_emulated":False,
            "qemu_private_tmpfs":True,
            "proc_self_access_errors_observed":bool(re.search(
                r"(?:couldn.t open|failed to load|error opening) /proc/self/",
                out+"\n"+err+"\n"+"\n".join(r["message"] for r in records),re.I)),
            "output_headers":artifacts}


# Runtime probe source policy is independent of path translation support.
ART_REQUIRED_SOURCES=frozenset({"system","runtime","art","statsd"})
ART_OPTIONAL_SOURCES=frozenset({"i18n","neuralnetworks","tzdata"})


def art_sources_valid(sources):
    labels=set(sources)
    return ART_REQUIRED_SOURCES<=labels<=ART_REQUIRED_SOURCES|ART_OPTIONAL_SOURCES


def probe(sources,graph,scratch,source,pin,*,qemu_compare=None):
    if os.geteuid()==0:
        raise ValueError("Non-root execution required")
    qemu,bwrap=shutil.which("qemu-arm-static"),shutil.which("bwrap")
    if not qemu or not bwrap:
        raise ValueError("Isolated QEMU unavailable")
    if not art_sources_valid(sources) or graph["status"]!="SELECTED_ART_DEPENDENCY_CANDIDATES_ONLY" or graph["review"]:
        raise ValueError("Incomplete ART candidate graph")
    if any(not e["eligible_candidates"] for e in graph["edges"]):
        raise ValueError("Missing eligible ART provider")
    objects=graph["objects"]
    if not {LINKER,DEX,STUB}<=set(objects) or not 1<=len(objects)<=MAX_OBJECTS:
        raise ValueError("Missing or excessive original objects")
    guest=scratch/"art-guest"
    guest.mkdir()
    for path in ("system/bin","system/lib","dev","proc","tmp","data","linkerconfig"):
        (guest/path).mkdir(parents=True,exist_ok=True)
    (guest/"qemu").touch()
    staged={}
    total=0
    for key,row in sorted(objects.items()):
        rel=guest_path(key)
        if key==STUB:
            continue
        label,path=key.split(":",1)
        tool,image,workspace=sources[label]
        raw=ext4_member(tool,image,path,MAX_MEMBER,workspace)
        if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
            raise ValueError("Original ART object digest mismatch: "+key)
        total+=len(raw)
        if total>MAX_BYTES:
            raise ValueError("ART stage exceeds byte budget")
        target=guest/rel.lstrip("/")
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o555 if key in (LINKER,DEX) else 0o444)
        staged[rel]=row["sha256"]
    (guest/"system/bin/linker").symlink_to("../../apex/com.android.runtime/bin/linker")
    cfg=config(objects)
    (guest/"linkerconfig/ld.config.txt").write_text(cfg)
    # Separate physical paths and explicit synthetic namespace links.
    # No LD_LIBRARY_PATH, no activation, no host files or writable mounts.
    rows={}
    for name,args in (("linker-list",[guest_path(LINKER),"--list",guest_path(DEX)]),
                      ("dex2oat-help",[guest_path(DEX),"--help"]),
                      ("dex2oat-noargs",[guest_path(DEX)]),
                      ("dex2oat-invalid",[guest_path(DEX),INVALID_OPTION])):
        rows[name]=run_case(str(Path(qemu).resolve()),bwrap,guest,scratch,name,args,staged)
    passed=(rows["linker-list"]["status"]=="MARKER_PASS" and all(
        rows[name]["status"]=="ARGUMENT_HANDLER_OBSERVED"
        for name in ("dex2oat-help","dex2oat-noargs","dex2oat-invalid")))
    boot={"status":"NOT_TESTED"}
    baseline_qemu=str(Path(qemu).resolve())
    if passed:
        try:
            from r800_wear51_art_boot_probe import stage, arguments
            jars=stage(sources,guest)
            boot={"status":"REVIEW_REQUIRED","boot_jars":jars,"safe_to_flash":False}
            if jars["status"]=="SELECTED_ART_BOOT_JARS_ONLY":
                with tempfile.TemporaryDirectory(prefix="wear51-boot-",dir=scratch) as outdir:
                    result=run_case(str(Path(qemu).resolve()),bwrap,guest,scratch,"boot-image",
                                    arguments(jars["classpath"]),staged,boot_output=Path(outdir))
                    boot.update(status=result["status"],result=result,
                                baseline_qemu={"version":subprocess.check_output([baseline_qemu,"--version"],text=True,timeout=10).splitlines()[0],
                                               "sha256":sha(Path(baseline_qemu).read_bytes())})
                if qemu_compare is not None:
                    # Same guest, namespace, JARs, arguments and CPU model.
                    # Separate output and log directories, no retry fallback.
                    comparison={"status":"REVIEW_REQUIRED"}
                    boot["comparison"]=comparison
                    try:
                        work=Path(qemu_compare)
                        alternate=work/"extracted/usr/bin/qemu-arm-static"
                        meta=json.loads((work/"comparator.json").read_text())
                        if alternate.is_symlink() or not alternate.is_file() or sha(alternate.read_bytes())!=meta["qemu_sha256"]:
                            raise ValueError("Comparator binary digest mismatch")
                        version=subprocess.check_output([str(alternate),"--version"],text=True,timeout=10).splitlines()[0]
                        if version!=meta["qemu_version"] or not version.startswith("qemu-arm version 8.2.2") or meta["host_install_performed"] is not False:
                            raise ValueError("Unexpected comparator provenance")
                        with tempfile.TemporaryDirectory(prefix="wear51-compare-",dir=scratch) as compdir:
                            comp=Path(compdir)
                            (comp/"data").mkdir()
                            control=run_case(str(alternate),bwrap,guest,comp,"linker-list",
                                [guest_path(LINKER),"--list",guest_path(DEX)],staged)
                            comparison.update(qemu=meta,linker_control=control)
                            if control["status"]=="MARKER_PASS":
                                alternate_result=run_case(str(alternate),bwrap,guest,comp,"boot-image",
                                    arguments(jars["classpath"]),staged,boot_output=comp/"data")
                                comparison.update(status=alternate_result["status"],result=alternate_result)
                                if alternate_result["status"]=="BOOT_OUTPUT_HEADERS_OBSERVED":
                                    from r800_wear51_vm_probe import experiment
                                    comparison["java_vm"]=experiment(sources,guest,scratch,comp/"data",alternate_result,jars,str(alternate),bwrap)
                                if alternate_result["status"]=="BOOT_OUTPUT_HEADERS_OBSERVED":
                                    with tempfile.TemporaryDirectory(prefix="wear51-speed-",dir=scratch) as speed_dir:
                                        speed=Path(speed_dir)
                                        (speed/"data").mkdir()
                                        speed_args=arguments(jars["classpath"],compiler_filter="speed")
                                        speed_result=run_case(str(alternate),bwrap,guest,speed,"boot-image",
                                            speed_args,staged,boot_output=speed/"data")
                                        verify_bytes=alternate_result["output_headers"]["boot.oat"]["elf_segments"]["executable_file_bytes"]
                                        speed_bytes=speed_result.get("output_headers",{}).get("boot.oat",{}).get(
                                            "elf_segments",{}).get("executable_file_bytes")
                                        comparison["speed_experiment"]={"status":"SPEED_EXECUTABLE_SEGMENT_GROWTH_OBSERVED" if
                                            speed_result["status"]=="BOOT_OUTPUT_HEADERS_OBSERVED" and
                                            speed_bytes is not None and speed_bytes>verify_bytes else "REVIEW_REQUIRED",
                                            "compiler_filter":"speed","arguments":speed_args,
                                            "verify_executable_file_bytes":verify_bytes,
                                            "speed_executable_file_bytes":speed_bytes,
                                            "result":speed_result,"machine_code_validated":False,"safe_to_flash":False}
                        if comparison.get("speed_experiment",{}).get("status")=="SPEED_EXECUTABLE_SEGMENT_GROWTH_OBSERVED":
                            from r800_wear51_art_boot_probe import compare_runs, image_difference
                            deterministic_args=arguments(jars["classpath"],compiler_filter="verify",force_determinism=True)
                            repeats=[]
                            diff={"status":"NOT_TESTED"}
                            with tempfile.TemporaryDirectory(prefix="wear51-determinism-",dir=scratch) as tmp:
                                for index in range(2):
                                    repeat=Path(tmp)/str(index)
                                    (repeat/"data").mkdir(parents=True)
                                    repeats.append(run_case(str(alternate),bwrap,guest,repeat,"boot-image",
                                        deterministic_args,staged,boot_output=repeat/"data"))
                                if all(r["status"]=="BOOT_OUTPUT_HEADERS_OBSERVED" for r in repeats):
                                    diff=image_difference(Path(tmp)/"0/data/boot.art",Path(tmp)/"1/data/boot.art",
                                        [r["output_headers"]["boot.art"] for r in repeats])
                            comparison["determinism"]={**compare_runs(*repeats),"arguments":deterministic_args,
                                "compiler_filter":"verify","force_determinism":True,"runs":repeats,
                                "image_difference":diff,
                                "qemu_sha256":meta["qemu_sha256"],"synthetic_config_sha256":sha(cfg.encode()),
                                "jar_sha256":{n:v["sha256"] for n,v in jars["members"].items()},
                                "staged_sha256":staged,"source_sha":source,"system_sha256":pin}
                        if sha(alternate.read_bytes())!=meta["qemu_sha256"]:
                            raise ValueError("Comparator binary changed")
                    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
                        comparison.update(status="REVIEW_REQUIRED",reason=str(exc))
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            boot.update(status="REVIEW_REQUIRED",reason=str(exc),safe_to_flash=False)
    return {"schema":"galwear-r800-wear51-art-startup-v2","source_sha":source,
            "system_sha256":pin,"qemu_cpu":"max","staged_sha256":staged,
            "excluded_system_ld_android_sha256":objects[STUB]["sha256"],
            "synthetic_config_sha256":sha(cfg.encode()),"synthetic_config":cfg,
            "results":rows,"boot_image_probe":boot,
            "status":"DEX2OAT_ARGUMENT_HANDLER_PROBE_ONLY" if passed else "REVIEW_REQUIRED",
            "android_namespace_runtime_verified":False,"art_initialized":False,
            "dex_compilation_verified":False,"hardware_tested":False,"safe_to_flash":False}
