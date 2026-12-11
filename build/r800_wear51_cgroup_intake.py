#!/usr/bin/env python3
"""Read-only donor cgroup configuration inventory and effective kernel comparison."""
import hashlib
import json
from pathlib import Path
import re

from r800_graphics_donor_binding import checkout_sha
from r800_framework_inventory import ext4_member
from r800_pixel_runtime_layout import list_directory
from r800_storage_isolation import parse

ROOTS={"system":("/system/etc","/etc"),"vendor":("/etc","/vendor/etc")}
NAMES=re.compile(r"(?:cgroups|task_profiles)(?:_[0-9]{1,3})?\.json")
MAX_JSON=512*1024
SYMBOLS=("CGROUPS","MEMCG","MEMCG_SWAP","MEMCG_SWAP_ENABLED","MEMCG_KMEM",
         "BLK_CGROUP","CGROUP_SCHED","FAIR_GROUP_SCHED","CFS_BANDWIDTH",
         "RT_GROUP_SCHED","CGROUP_PIDS","CGROUP_RDMA","CGROUP_FREEZER",
         "CPUSETS","PROC_PID_CPUSET","CGROUP_DEVICE","CGROUP_CPUACCT",
         "CGROUP_PERF","CGROUP_BPF","CGROUP_DEBUG","SCHED_TUNE","PSI",
         "PSI_DEFAULT_DISABLED","CGROUP_NET_PRIO","CGROUP_NET_CLASSID")
CONTROLLER_SYMBOL={"cpu":"CGROUP_SCHED","cpuacct":"CGROUP_CPUACCT",
                   "cpuset":"CPUSETS","memory":"MEMCG","freezer":"CGROUP_FREEZER",
                   "schedtune":"SCHED_TUNE","stune":"SCHED_TUNE","blkio":"BLK_CGROUP",
                   "io":"BLK_CGROUP","pids":"CGROUP_PIDS","devices":"CGROUP_DEVICE",
                   "perf_event":"CGROUP_PERF","rdma":"CGROUP_RDMA"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate donor JSON key")
        result[key]=value
    return result


def summarize_json(raw,filename):
    if not isinstance(raw,bytes) or not 0<len(raw)<=MAX_JSON:
        raise ValueError("Invalid cgroup JSON size")
    data=json.loads(raw.decode("utf-8"),object_pairs_hook=unique_object)
    if not isinstance(data,dict):
        raise ValueError("Expected cgroup JSON object")
    result={"bytes":len(raw),"sha256":sha(raw),"top_level_keys":sorted(data),
            "controllers":[],"profile_counts":{}}
    def controllers(items,version):
        if not isinstance(items,list) or len(items)>128:
            raise ValueError("Invalid controller list")
        for item in items:
            if not isinstance(item,dict) or not isinstance(item.get("Controller"),str):
                raise ValueError("Invalid controller record")
            name=item["Controller"]
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",name):
                raise ValueError("Unexpected controller name")
            path=item.get("Path")
            if path is not None and (not isinstance(path,str) or len(path)>512):
                raise ValueError("Invalid controller path")
            result["controllers"].append({"name":name,"version":version,"path":path,
                    "optional_literal":item.get("Optional") if isinstance(item.get("Optional"),bool) else None})
    if filename.startswith("cgroups"):
        if "Cgroups" in data:
            controllers(data["Cgroups"],1)
        if "Cgroups2" in data:
            v2=data["Cgroups2"]
            if not isinstance(v2,dict):
                raise ValueError("Invalid cgroup v2 object")
            controllers(v2.get("Controllers",[]),2)
            result["v2_root"]=v2.get("Path")
    else:
        for key in ("Attributes","Profiles","AggregateProfiles"):
            if key in data:
                if not isinstance(data[key],list) or len(data[key])>4096:
                    raise ValueError("Invalid task profile inventory")
                result["profile_counts"][key]=len(data[key])
    return result


def inspect_cgroup_members(tool,image,scratch,base):
    """Use caller's pinned private snapshot; do not copy donor JSON into repository."""
    rows={}
    directories={}
    for root in ROOTS[base]:
        for directory in (root,root+"/task_profiles"):
            listing=list_directory(tool,image,directory)
            directories[directory]=listing["status"]
            for name,entry in sorted(listing["entries"].items()):
                if not NAMES.fullmatch(name):
                    continue
                path=directory+"/"+name
                if len(rows)>=128:
                    raise ValueError("Cgroup member budget exceeded")
                if entry["type"]!="regular":
                    rows[path]={"status":"NONREGULAR_REVIEW","type":entry["type"]}
                    continue
                raw=ext4_member(tool,image,path,MAX_JSON,scratch)
                if raw is None or len(raw)!=entry["bytes"]:
                    raise ValueError("Cgroup configuration member changed")
                # Preserve observed file evidence even if future donor schema differs.
                try:
                    row=summarize_json(raw,name)
                    rows[path]={"status":"JSON_STRUCTURE_OBSERVED",**row}
                except (ValueError,TypeError,RecursionError) as exc:
                    rows[path]={"status":"JSON_SCHEMA_REVIEW","bytes":len(raw),"sha256":sha(raw),
                                "reason":str(exc)[:240]}
    return {"status":"ORIGINAL_CGROUP_CONFIG_INVENTORY_ONLY","directories":directories,
            "members":rows,"effective_merge_verified":False,"safe_to_flash":False}


def compare_configs(target,virt,expected_virt_sha,rows,scan,source):
    if (scan.get("source_sha")!=source or
            scan.get("status")!="VIRT_WEAR51_INERT_R800_ROOT_VENDOR_DIRECT_IMPORT_SCAN_ONLY" or
            scan.get("original_import_failures_observed")!={} or scan.get("safe_to_flash") is not False or
            scan.get("config_sha256")!=expected_virt_sha or sha(virt)!=expected_virt_sha or
            set(rows)!={"system","vendor"}):
        raise ValueError("Same-head direct import control and effective config required")
    t,v=parse(target.decode("utf-8")),parse(virt.decode("utf-8"))
    symbols={key:{"target":t.get("CONFIG_"+key,"UNOBSERVED"),
                  "virt":v.get("CONFIG_"+key,"UNOBSERVED")} for key in SYMBOLS}
    if symbols["CGROUPS"]["target"]!="y" or symbols["CGROUPS"]["virt"]=="y":
        raise ValueError("Expected target/diagnostic Cgroups difference")
    hints=[]
    for base,row in sorted(rows.items()):
        inventory=row["cgroup_config_inventory"]
        if (row.get("source_sha")!=source or row.get("partition")!=base or
                row.get("status")!="ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY" or
                inventory.get("status")!="ORIGINAL_CGROUP_CONFIG_INVENTORY_ONLY" or
                inventory.get("safe_to_flash") is not False or inventory.get("effective_merge_verified") is not False):
            raise ValueError("Same-head donor configuration evidence required")
        for path,member in sorted(inventory["members"].items()):
            for controller in member.get("controllers",[]):
                symbol=CONTROLLER_SYMBOL.get(controller["name"])
                hints.append({"partition":base,"path":path,**controller,"config_symbol_hint":symbol,
                              "config_values":symbols.get(symbol)})
    return {"status":"CGROUP_DONOR_AND_KERNEL_CONFIG_COMPARISON_ONLY","source_sha":source,
            "target_config_sha256":sha(target),"virt_config_sha256":sha(virt),"symbols":symbols,
            "controller_hints":hints,"inventories":{k:r["cgroup_config_inventory"] for k,r in rows.items()},
            "target_enabled_virt_not_enabled":[k for k,x in symbols.items() if x["target"]=="y" and x["virt"]!="y"],
            "effective_donor_merge_verified":False,"controller_mapping_verified":False,
            "cgroup_setup_runtime_verified":False,"kernel_changed":False,"safe_to_flash":False}


def inspect_comparison(rows,scan,config_report,virt_path,source,repo):
    checkout_sha(source)
    if (config_report.get("profile")!="compat-policy-block" or
            config_report.get("compiled_kernel_sha256")!=scan.get("kernel_sha256") or
            config_report.get("safe_to_flash") is not False):
        raise ValueError("Exact diagnostic kernel config report required")
    def read(path):
        path=Path(path)
        if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=1024*1024:
            raise ValueError("Invalid kernel config input")
        return path.read_bytes()
    result=compare_configs(read(Path(repo)/"src/kernel/r800.config"),read(virt_path),
                           config_report["config_sha256"],rows,scan,source)
    checkout_sha(source)
    return result
