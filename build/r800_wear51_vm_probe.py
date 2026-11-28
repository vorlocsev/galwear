#!/usr/bin/env python3
"""Isolated original dalvikvm32 Java execution experiment.

No native-code execution claim: explicitly use the interpreter and a private
verify-mode boot image. All generated and original binary files stay temporary.
"""
import hashlib
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

from r800_framework_inventory import ext4_member, classify, MAX_MEMBER
from r800_pixel_runtime_layout import list_directory
from r800_wear51_art_dependencies import audit, ROOTS, NAME, VM_MAX_BYTES, VM_MAX_OBJECTS, MAX_PUBLIC_PRELOADS
from r800_wear51_art_boot_probe import OUTPUTS, MAX_OUTPUT, ART_ROOT, ICU_JAR, boot_classpath, arguments
from r800_wear51_java_fixture import build, CLASS, MISSING_CLASS
from r800_android_userspace_preflight import read_regular

VM="art:/bin/dalvikvm32"
PUBLIC_LIBRARIES="/system/etc/public.libraries.txt"
MAX_PUBLIC_LIBRARIES=64*1024
NATIVE_CANDIDATES=("libjavacore.so","libopenjdk.so","libopenjdkjvm.so","libandroidio.so")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_public_libraries(sources):
    tool,image,workspace=sources["system"]
    raw=ext4_member(tool,image,PUBLIC_LIBRARIES,MAX_PUBLIC_LIBRARIES,workspace)
    if not raw or len(raw)>MAX_PUBLIC_LIBRARIES or b"\0" in raw:
        raise ValueError("Original public.libraries.txt missing or invalid")
    raw.decode("utf-8")
    return raw


def preload_names(raw):
    """Read ARM32 preload entries; the original config remains untouched."""
    selected=[]
    for line in raw.decode("utf-8").splitlines():
        line=line.strip()
        if not line or line.startswith("#"):
            continue
        name,*flags=line.split(" ")
        if (not NAME.fullmatch(name) or not name.startswith("lib") or not name.endswith(".so")
                or len(flags)>2 or len(set(flags))!=len(flags)
                or set(flags)-{"32","64","nopreload"} or {"32","64"}<=set(flags)):
            raise ValueError("Malformed public library entry: "+line)
        if "64" not in flags and "nopreload" not in flags and name not in selected:
            selected.append(name)
    if not 0<len(selected)<=MAX_PUBLIC_PRELOADS:
        raise ValueError("Public preload selection outside budget")
    return selected


def stage_public_libraries(sources,guest):
    """Preserve the exact donor NativeLoader configuration, never synthesize it."""
    raw=read_public_libraries(sources)
    target=guest/PUBLIC_LIBRARIES.lstrip("/")
    target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("xb") as stream:
        stream.write(raw)
    target.chmod(0o444)
    if read_regular(target,MAX_PUBLIC_LIBRARIES)!=raw:
        raise ValueError("Public libraries staging mismatch")
    return {"path":PUBLIC_LIBRARIES,"source":"system","sha256":sha(raw),"bytes":len(raw),
            "status":"ORIGINAL_READ_ONLY_CONFIG"}


def icu_jni_root(sources):
    """Select the observed ICU JNI request from exactly one original ARM32 location."""
    found=[]
    for label in ("art","i18n"):
        if label not in sources:
            continue
        tool,image,workspace=sources[label]
        listing=list_directory(tool,image,"/lib")["entries"]
        if listing.get("libicu_jni.so",{}).get("type")=="regular":
            found.append(label+":/lib/libicu_jni.so")
    if len(found)!=1:
        raise ValueError("ICU JNI original provider missing or ambiguous: "+str(found))
    return found[0]


TZ8="/etc/tz/versioned/8"
TZ_MEMBERS=(TZ8+"/tz_version",TZ8+"/tzdata",TZ8+"/tzlookup.xml",
            TZ8+"/telephonylookup.xml",*(TZ8+"/icu/"+n for n in
            ("metaZones.res","windowsZones.res","zoneinfo64.res","timezoneTypes.res")))
MAX_DATA_BYTES=64*1024**2


def stage_locale_data(sources,guest):
    """Stage selected original Android 15 data only; no host ICU/TZ fallback."""
    tool,image,workspace=sources["i18n"]
    entries=list_directory(tool,image,"/etc/icu")["entries"]
    icu=[n for n,v in entries.items() if v.get("type")=="regular"
         and re.fullmatch(r"icudt[0-9]{2,3}l\.dat",n)]
    if len(icu)!=1:
        raise ValueError("Original ICU data missing or ambiguous: "+str(icu))
    selections=[("i18n","/etc/icu/"+icu[0]),*(("tzdata",p) for p in TZ_MEMBERS)]
    evidence={}
    total=0
    for label,path in selections:
        tool,image,workspace=sources[label]
        raw=ext4_member(tool,image,path,MAX_DATA_BYTES-total,workspace)
        if not raw or len(raw)>MAX_DATA_BYTES-total:
            raise ValueError("Original locale member missing or exceeds budget: "+path)
        total+=len(raw)
        rel="/apex/com.android."+label+path
        target=guest/rel.lstrip("/")
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o444)
        if read_regular(target,MAX_DATA_BYTES)!=raw:
            raise ValueError("Locale data staging mismatch: "+path)
        evidence[rel]={"source":label,"bytes":len(raw),"sha256":sha(raw)}
    return {"status":"ORIGINAL_READ_ONLY_LOCALE_DATA","members":evidence,"bytes":total,
            "tz_format_major":8}


def stage_icu_jar(sources,guest):
    """Use original i18n Java classes, not synthetic registration stubs."""
    tool,image,workspace=sources["i18n"]
    raw=ext4_member(tool,image,"/javalib/core-icu4j.jar",MAX_MEMBER,workspace)
    if not raw:
        raise ValueError("Original ICU Java archive missing")
    info=classify("/javalib/core-icu4j.jar",raw,validate_dex=True)
    if info["kind"]!="JAR_DEX_HEADER_INVENTORY_ONLY" or not info["dex_entries"]:
        raise ValueError("ICU Java archive has no embedded DEX")
    target=guest/ICU_JAR.lstrip("/")
    target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("xb") as stream:
        stream.write(raw)
    target.chmod(0o444)
    if read_regular(target,MAX_MEMBER)!=raw:
        raise ValueError("ICU Java archive staging mismatch")
    return {"path":ICU_JAR,"source":"i18n","status":"ORIGINAL_READ_ONLY_JAR",**info}


def vm_arguments(classpath,cls,*,include_icu=False):
    if cls not in (CLASS,MISSING_CLASS):
        raise ValueError("Unexpected synthetic Java class")
    if classpath!=boot_classpath(include_icu=include_icu):
        raise ValueError("Unexpected selected boot classpath")
    return [ART_ROOT+"/bin/dalvikvm32","-Xint",
            "-Xbootclasspath:"+":".join(classpath),
            "-Xbootclasspath-locations:"+":".join(classpath),
            "-Ximage:/data/boot.art","-Xms64m","-Xmx512m",
            "-cp","/data/probe.dex",cls]


def verify_interpreter_cases(cases):
    """Re-evaluate raw case evidence, not merely the stored PASS labels."""
    from r800_wear51_art_probe import evaluate_case
    expected={"vm-java":("JAVA_MARKER_PASS",CLASS,0),
              "vm-missing-class":("MISSING_CLASS_CONTROL_PASS",MISSING_CLASS,1)}
    if set(cases)!={"vm-linker-list",*expected}:
        raise ValueError("Unexpected VM case set")
    linker=cases["vm-linker-list"]
    if (linker.get("status")!="MARKER_PASS" or linker.get("exit_code")!=0
            or linker.get("timeout") is not False or linker.get("output_capped") is not False):
        raise ValueError("VM linker control failed")
    for name,(status,cls,code) in expected.items():
        row=cases[name]
        if (row.get("status")!=status or row.get("exit_code")!=code
                or row.get("timeout") is not False or row.get("output_capped") is not False
                or row.get("arguments")!=vm_arguments(boot_classpath(include_icu=True),cls,include_icu=True)):
            raise ValueError("VM case evidence mismatch: "+name)
        actual,marker,_=evaluate_case(name,code,row["stdout_tail"],row["stderr_tail"],
                                      row["logdw_records"],False,False,{})
        if actual!=status or not marker:
            raise ValueError("VM raw execution evidence failed: "+name)
    return True


def experiment(sources,guest,scratch,boot_dir,boot_result,jars,qemu,bwrap):
    from r800_wear51_art_probe import guest_path, config, run_case, LINKER, DEX, STUB
    result={"status":"REVIEW_REQUIRED","java_code_executed":False,
            "compiled_java_code_executed":False,"android_boot_tested":False,
            "safe_to_flash":False}
    try:
        if boot_result.get("status")!="BOOT_OUTPUT_HEADERS_OBSERVED":
            raise ValueError("Successful private verify-mode boot image required")
        tool,image,workspace=sources["art"]
        listing=list_directory(tool,image,"/lib")["entries"]
        observed=[n for n in NATIVE_CANDIDATES if listing.get(n,{}).get("type")=="regular"]
        result["selected_native_candidates"]=observed
        public_raw=read_public_libraries(sources)
        names=preload_names(public_raw)
        result["public_preloads"]={"sha256":sha(public_raw),"names":names,"abi":"arm"}
        icu_root=icu_jni_root(sources)
        result["icu_jni_root"]=icu_root
        graph=audit(sources,roots=(*ROOTS,VM,*("art:/lib/"+n for n in observed),icu_root),public_preloads=names)
        result["graph_summary"]={"roots":graph["roots"],"counts":graph["counts"],
                                 "review":graph["review"],
                                 "unresolved":[e for e in graph["edges"] if not e["eligible_candidates"]]}
        objects=graph["objects"]
        if not {VM,LINKER,DEX,STUB}<=set(objects) or len(objects)>VM_MAX_OBJECTS or graph["review"] or result["graph_summary"]["unresolved"]:
            raise ValueError("VM selected dependency closure requires review")
        with tempfile.TemporaryDirectory(prefix="wear51-vm-",dir=scratch) as tmp:
            work=Path(tmp)
            vm_guest=work/"guest"
            shutil.copytree(guest,vm_guest,symlinks=True)
            # Preserve the five-JAR baseline and its independent gates.
            if jars["classpath"]!=boot_classpath():
                raise ValueError("Unexpected baseline classpath")
            for name in OUTPUTS:
                row=boot_result["output_headers"][name]
                raw=read_regular(boot_dir/name,MAX_OUTPUT)
                if row["status"]!="HEADER_OBSERVED" or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                    raise ValueError("Baseline boot image changed: "+name)
            result["icu_jar"]=stage_icu_jar(sources,vm_guest)
            vm_cp=boot_classpath(include_icu=True)
            result["vm_classpath"]=vm_cp
            extended=work/"extended"
            extended.mkdir()
            (extended/"data").mkdir()
            compiler_args=arguments(vm_cp,include_icu=True)
            # Compile in a separate private output directory before enabling
            # VM-only namespace changes; never reuse mismatched boot images.
            extended_result=run_case(qemu,bwrap,vm_guest,extended,"boot-image",
                                     compiler_args,{},boot_output=extended/"data")
            result["extended_boot"]={"arguments":compiler_args,"result":extended_result}
            if extended_result["status"]!="BOOT_OUTPUT_HEADERS_OBSERVED":
                return result
            boot_dir=extended/"data"
            boot_result=extended_result
            staged={}
            total=0
            for key,row in sorted(objects.items()):
                if key==STUB:
                    continue
                label,path=key.split(":",1)
                tool,image,workspace=sources[label]
                raw=ext4_member(tool,image,path,MAX_MEMBER,workspace)
                if raw is None or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                    raise ValueError("VM object digest mismatch: "+key)
                total+=len(raw)
                if total>VM_MAX_BYTES:
                    raise ValueError("VM staging budget exceeded")
                rel=guest_path(key)
                target=vm_guest/rel.lstrip("/")
                target.parent.mkdir(parents=True,exist_ok=True)
                if target.exists():
                    if target.is_symlink() or read_regular(target,MAX_MEMBER)!=raw:
                        raise ValueError("Existing VM object differs: "+key)
                else:
                    with target.open("xb") as stream:
                        stream.write(raw)
                    target.chmod(0o555 if key in (VM,LINKER,DEX) else 0o444)
                staged[rel]=row["sha256"]
            result["public_libraries"]=stage_public_libraries(sources,vm_guest)
            if result["public_libraries"]["sha256"]!=result["public_preloads"]["sha256"]:
                raise ValueError("Public preload config changed")
            result["locale_data"]=stage_locale_data(sources,vm_guest)
            cfg=config(objects,vm_oat=True,public_preloads=names)
            (vm_guest/"linkerconfig/ld.config.txt").write_text(cfg)
            data=vm_guest/"data"
            arm=data/"arm"
            arm.mkdir()
            boot_pins={}
            for name in OUTPUTS:
                row=boot_result["output_headers"][name]
                raw=read_regular(boot_dir/name,MAX_OUTPUT)
                if row["status"]!="HEADER_OBSERVED" or len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
                    raise ValueError("Boot image input changed: "+name)
                (arm/name).write_bytes(raw)
                (arm/name).chmod(0o444)
                boot_pins[name]=row["sha256"]
            fixture=build()
            (data/"probe.dex").write_bytes(fixture)
            (data/"probe.dex").chmod(0o444)
            result.update(staged_sha256=staged,boot_sha256=boot_pins,
                          fixture_sha256=sha(fixture),fixture_bytes=len(fixture),
                          config_sha256=sha(cfg.encode()),execution_mode="interpreter",
                          cases={})
            cases=result["cases"]
            cases["vm-linker-list"]=run_case(qemu,bwrap,vm_guest,work,"vm-linker-list",
                    [guest_path(LINKER),"--list",guest_path(VM)],staged)
            if cases["vm-linker-list"]["status"]!="MARKER_PASS":
                return result
            for name,cls in (("vm-java",CLASS),("vm-missing-class",MISSING_CLASS)):
                args=vm_arguments(vm_cp,cls,include_icu=True)
                cases[name]=run_case(qemu,bwrap,vm_guest,work,name,args,staged)
                cases[name]["arguments"]=args
            if (cases["vm-java"]["status"]=="JAVA_MARKER_PASS" and
                    cases["vm-missing-class"]["status"]=="MISSING_CLASS_CONTROL_PASS"):
                verify_interpreter_cases(cases)
                result.update(status="JAVA_INTERPRETER_FIXTURE_ONLY",java_code_executed=True)
    except (OSError,ValueError,RuntimeError,KeyError,OverflowError,subprocess.SubprocessError) as exc:
        result.update(status="REVIEW_REQUIRED",reason=str(exc))
    return result
