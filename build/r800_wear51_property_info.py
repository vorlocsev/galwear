#!/usr/bin/env python3
"""Build a pinned AOSP 15 host serializer; only metadata leaves private CI."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from r800_wear51_property_intake import CONTEXT_NAMES, property_text
from r800_wear51_selinux_intake import sha

CORE="fc7bc8c4bfb4c6095e34ea784509dae56f25b486"
BASE="68f963c62f7fddc70c34df141d943ae0f7631020"
SOURCES=(("core","https://github.com/aosp-mirror/platform_system_core.git",CORE),
         ("base","https://android.googlesource.com/platform/system/libbase",BASE))
ORDER=("system","system_ext","vendor","product","odm")
MAX_BYTES=4*1024**2

PROBE_NAME="debug.galwear.property_probe"

def parse_marker(stdout):
    match=re.fullmatch(r"([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+)\n"
                       r"debug\.galwear\.property_probe (u:object_r:[A-Za-z0-9_]+:s0) ([A-Za-z0-9_.+ -]{1,256})",
                       stdout.strip())
    if not match:
        raise ValueError("Invalid serializer evidence marker")
    count,exact,size,contexts,types=map(int,match.groups()[:5])
    if not 0<exact<=count<=65536 or not 24<=size<=MAX_BYTES or not 0<contexts<=65536 or not 0<types<=65536:
        raise ValueError("Serializer evidence values outside bounds")
    return (count,exact,size,contexts,types),{"name":PROBE_NAME,"context":match[6],"type":match[7]}

def run(args,timeout):
    proc=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=timeout,check=False)
    if proc.returncode:
        # Keep compiler/network diagnostics bounded; do not dump original contexts.
        raise ValueError("Command failed: "+str(args[0])+" exit="+str(proc.returncode)
                         +" stderr="+proc.stderr[-8192:])
    return proc.stdout

def checkout(root,url,commit):
    run(["git","init","-q",root],15)
    run(["git","-C",root,"fetch","--depth=1",url,commit],180)
    run(["git","-C",root,"checkout","--detach","FETCH_HEAD"],60)
    if run(["git","-C",root,"rev-parse","HEAD"],15).strip()!=commit:
        raise ValueError("AOSP source commit mismatch")
    if run(["git","-C",root,"status","--porcelain"],15).strip():
        raise ValueError("AOSP source checkout not clean")

def build_and_control(work,result):
    """Compile exactly the same host tool for both fixture and donor runs."""
    compiler=shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        raise ValueError("Host C++ compiler unavailable")
    for label,url,commit in SOURCES:
        checkout(work/label,url,commit)
    serializer=work/"core/property_service/libpropertyinfoserializer"
    parser=work/"core/property_service/libpropertyinfoparser"
    base=work/"base"
    driver=Path(__file__).resolve().parents[1]/"src/android/wear51-property-info.cpp"
    exe=work/"property-info"
    # AOSP host builds use libc++; Ubuntu clang defaults to libstdc++.
    # Supply missing transitive standard includes without changing AOSP sources.
    compat_flags=["-include","algorithm","-include","cstring","-include","utility"]
    run([compiler,"-std=c++20",*compat_flags,"-O2","-ffunction-sections","-fdata-sections",
         "-Wl,--gc-sections","-I"+str(serializer/"include"),"-I"+str(parser/"include"),
         "-I"+str(base/"include"),driver,serializer/"property_info_file.cpp",
         serializer/"property_info_serializer.cpp",serializer/"trie_builder.cpp",
         serializer/"trie_serializer.cpp",parser/"property_info_parser.cpp",
         base/"strings.cpp","-o",exe],120)
    result.update(host_serializer_compiled=True,host_compatibility_flags=compat_flags,
                  compiler_version=run([compiler,"--version"],15).splitlines()[0],
                  serializer_sha256=sha(exe.read_bytes()))
    for label,url,commit in SOURCES:
        if run(["git","-C",work/label,"rev-parse","HEAD"],15).strip()!=commit or run(["git","-C",work/label,"status","--porcelain"],15).strip():
            raise ValueError("AOSP source checkout changed during host build")
    # Exercise the actual compiled serializer on known public test data
    # before reading original donor contexts. Keep the two gates separate.
    fixture=work/"fixture.contexts"
    fixture.write_text("ro.galwear.fixture u:object_r:default_prop:s0 exact string\n")
    fixture_out=work/"fixture.info"
    fixture_marker=run([exe,fixture_out,"--strict",fixture],30).strip()
    metrics,lookup=parse_marker(fixture_marker)
    if metrics[:2]!=(1,1) or lookup!={"name":PROBE_NAME,"context":"u:object_r:default_prop:s0","type":"string"} or not fixture_out.is_file() or fixture_out.stat().st_size!=metrics[2]:
        raise ValueError("AOSP serializer positive control failed")
    prefix=work/"prefix.contexts"
    prefix.write_text("ro.galwear.fixture u:object_r:default_prop:s0 exact string\n"
                      "debug.galwear. u:object_r:shell_prop:s0 prefix string\n")
    prefix_out=work/"prefix.info"
    prefix_metrics,prefix_lookup=parse_marker(run([exe,prefix_out,"--strict",prefix],30))
    if prefix_metrics[:2]!=(2,1) or prefix_lookup!={"name":PROBE_NAME,"context":"u:object_r:shell_prop:s0","type":"string"}:
        raise ValueError("AOSP serializer prefix lookup control failed")
    result["serializer_prefix_lookup_control_verified"]=True
    invalid=work/"invalid.contexts"
    invalid.write_text("ro.galwear.fixture u:object_r:default_prop:s0 invalid string\n")
    invalid_out=work/"invalid.info"
    rejected=subprocess.run([str(exe),str(invalid_out),"--strict",str(invalid)],capture_output=True,text=True,timeout=30,check=False)
    if rejected.returncode!=4 or invalid_out.exists():
        raise ValueError("AOSP serializer invalid grammar control failed")
    result.update(serializer_positive_control_verified=True,serializer_invalid_grammar_control_verified=True)
    return exe,driver

def self_test():
    import json
    if os.geteuid()==0:
        raise ValueError("Non-root runner required")
    result={"status":"REVIEW_REQUIRED","aosp_core_commit":CORE,
            "aosp_libbase_commit":BASE,"donor_contexts_tested":False,
            "property_area_initialized":False,"property_service_ready_verified":False,
            "safe_to_flash":False}
    with tempfile.TemporaryDirectory(prefix="wear51-property-host-test-") as tmp:
        build_and_control(Path(tmp),result)
    result["status"]="AOSP15_HOST_SERIALIZER_CONTROLS_PASS"
    print("WEAR51_PROPERTY_HOST_SELFTEST",json.dumps(result,sort_keys=True))

def serialize(report,root):
    result={"status":"REVIEW_REQUIRED","aosp_core_commit":CORE,"aosp_libbase_commit":BASE,
            "android_property_parser_verified":False,"property_area_initialized":False,
            "property_service_ready_verified":False,"android_init_started":False,
            "safe_to_flash":False}
    try:
        if os.geteuid()==0 or report["status"]!="ORIGINAL_INIT_PROPERTY_INPUTS_STATIC_ONLY":
            raise ValueError("Non-root runner and original split property inputs required")
        if report["property_policy_preflight"]["status"]!="ORIGINAL_PROPERTY_POLICY_RULES_OBSERVED_ONLY":
            raise ValueError("Original context and policy identity required")
        root=Path(root)
        paths=[]
        hashes={}
        for part in ORDER:
            if part not in report["property_contexts"]:
                if part=="odm": continue
                raise ValueError("Missing mandatory context partition")
            row=report["property_contexts"][part]
            path=root/CONTEXT_NAMES[part]
            if path.is_symlink() or not path.is_file() or path.stat().st_size!=row["bytes"] or row["bytes"]>MAX_BYTES:
                raise ValueError("Invalid staged context file")
            raw=path.read_bytes()
            if sha(raw)!=row["sha256"] or property_text(raw)!=row["text"]:
                raise ValueError("Original context identity mismatch")
            hashes[part]=sha(raw)
            paths.append(path)
        with tempfile.TemporaryDirectory(prefix="wear51-property-info-",dir=root) as tmp:
            work=Path(tmp)
            exe,driver=build_and_control(work,result)
            output=work/"property_info"
            # One unused reserved argument keeps the input list unambiguous.
            stdout=run([exe,output,"--strict",*paths],30).strip()
            metrics,probe_lookup=parse_marker(stdout)
            count,exact,size,contexts,types=metrics
            if (count!=report["active_property_context_entries"] or
                    exact!=sum(row["text"]["explicit_exact_entries"] for row in report["property_contexts"].values())
                    or not 0<size<=MAX_BYTES or output.stat().st_size!=size):
                raise ValueError("AOSP parser count/serialized size mismatch")
            raw=output.read_bytes()
            target=root/"property_info"
            with target.open("xb") as out:
                out.write(raw)
            target.chmod(0o400)
            if sha(target.read_bytes())!=sha(raw):
                raise ValueError("Property info readback mismatch")
            for part,path in zip(hashes,paths):
                if sha(path.read_bytes())!=hashes[part]:
                    raise ValueError("Original context changed during serialization")
            result.update(status="AOSP15_PROPERTY_INFO_SERIALIZED_ONLY",
                          android_property_parser_verified=True,
                          deterministic_serialization_verified=True,
                          exact_lookup_verified=exact,parsed_entries=count,
                          property_info_bytes=size,property_info_sha256=sha(raw),
                          context_count=contexts,type_count=types,context_sha256=hashes,
                          probe_lookup=probe_lookup,
                          driver_sha256=sha(driver.read_bytes()))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    return result

if __name__=="__main__":
    import sys
    if sys.argv[1:]!=["--self-test"]:
        raise SystemExit("usage: r800_wear51_property_info.py --self-test")
    self_test()
