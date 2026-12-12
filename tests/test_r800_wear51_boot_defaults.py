import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
from r800_wear51_boot_defaults import select_member,read_private
from r800_wear51_sm_labeled_image import sha


class TestBootDefaults(unittest.TestCase):
    def test_exact_candidates_only(self):
        same={"bytes":4,"sha256":"a"*64}
        self.assertEqual(select_member("system_a",{"/build.prop":same,"/system/build.prop":same}),"/system/build.prop")
        self.assertEqual(select_member("vendor",{"/build.prop":same,"/vendor/build.prop":same}),"/build.prop")
        self.assertEqual(select_member("system_ext",{"/system_ext/build.prop":same}),"/system_ext/build.prop")
        self.assertIsNone(select_member("product",{}))
        for part,rows in (("system",{}),("vendor",{}),("system",{"/etc/build.prop":same}),
                          ("system",{"/build.prop":same,"/system/build.prop":{**same,"sha256":"b"*64}}),
                          ("system",{"/system/build.prop":{**same,"bytes":True}}),("boot",{"/build.prop":same})):
            with self.assertRaises(ValueError):
                select_member(part,rows)

    def test_private_input_identity(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            target=root/"system.prop"
            raw=b"ro.build.version.sdk=35\n"
            target.write_bytes(raw)
            target.chmod(0o400)
            self.assertEqual(read_private(root,"system.prop",sha(raw),len(raw)),raw)
            for digest,size in (("b"*64,len(raw)),(sha(raw),len(raw)+1)):
                with self.assertRaises(ValueError):
                    read_private(root,"system.prop",digest,size)
            target.chmod(0o600)
            with self.assertRaises(ValueError):
                read_private(root,"system.prop",sha(raw))


    def test_defaults_entries_fixed_mount_plan(self):
        from r800_wear51_boot_defaults import defaults_entries
        label={"context":"u:object_r:system_file:s0","xattr_sha256":"a"*64}
        report={"status":"PRIVATE_ORIGINAL_BOOT_DEFAULTS_AND_APEX_MOUNTPOINT_INPUTS_ONLY",
                "private_readback_verified":True,"original_apex_mountpoint":label,
                "partitions":{k:{"canonical_path":f"/{k}/build.prop","build_prop_present":k in ("system","vendor"),
                    "partition_root":label,**label} for k in ("system","vendor","product","system_ext")}}
        self.assertEqual(set(defaults_entries(report)),{"/apex","/system/build.prop","/vendor","/vendor/build.prop"})
        report["partitions"]["product"]["build_prop_present"]=True
        with self.assertRaises(ValueError):
            defaults_entries(report)


    def test_stock_defaults_checkpoint_requires_exact_fingerprint(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import inspect_stock_defaults,DEFAULTS_MOUNT,STOCK_DEFAULTS_TOKEN,FINGERPRINT_PREFIX
        from r800_wear51_init_payload import STOCK_ENTRY,STOCK_MOUNT,STOCK_PROPERTY_TOKEN,ODM_MISSING
        fp="google/r11btwifi/r11btwifi:15/BW1A.251005.003.W1/14124465:user/release-keys"
        marker=FINGERPRINT_PREFIX+fp.encode()+b"'\n"
        good=b"Kernel command line: "+STOCK_PROPERTY_TOKEN.encode()+b" "+STOCK_DEFAULTS_TOKEN.encode()+b"\n"+DEFAULTS_MOUNT+b"\n"+STOCK_MOUNT+b"\n"+STOCK_ENTRY+b"\n"+ODM_MISSING+b"\n"+marker
        with patch("r800_wear51_init_payload.inspect_stock_init_entry",return_value={"android_init_started":True}):
            result=inspect_stock_defaults(good,fp,odm_absent=True)
            self.assertTrue(result["original_donor_fingerprint_derivation_observed"])
            self.assertFalse(result["fingerprint_property_readback_verified"])
            for bad in (good.replace(marker,b""),good+marker,good.replace(fp.encode(),b"unknown"),
                        good.replace(DEFAULTS_MOUNT,b"wrong"),good.replace(ODM_MISSING,ODM_MISSING.replace(b"odm_",b"vendor_")),
                        good.replace(marker,b"init: Failed to initialize property area\n"+marker),
                        good+b"init: Error setting property 'ro.build.fingerprint': err=1\n",
                        good+b"init: Couldn't load property file '/vendor/build.prop': missing\n"):
                with self.assertRaises(ValueError):
                    inspect_stock_defaults(bad,fp,odm_absent=True)


    def test_apex_checkpoint_requires_ordered_original_restorecon(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_apex_checkpoint,DEFAULTS_MOUNT,APEX_ALIAS,
            STOCK_APEX_TOKEN,RESTORECON_ENTRY,FINGERPRINT_PREFIX)
        from r800_wear51_init_payload import STOCK_MOUNT
        fp="google/r11btwifi/r11btwifi:15/BW1A.251005.003.W1/14124465:user/release-keys"
        mark=FINGERPRINT_PREFIX+fp.encode()+b"'"
        good=b"\n".join((b"Kernel command line: "+STOCK_APEX_TOKEN.encode(),DEFAULTS_MOUNT,
                        APEX_ALIAS,STOCK_MOUNT,mark,RESTORECON_ENTRY))+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_defaults",return_value={"android_init_started":True}):
            result=inspect_stock_apex_checkpoint(good,fp)
            self.assertTrue(result["original_restorecon_entry_observed"])
            self.assertFalse(result["apex_packages_activated_verified"])
            self.assertFalse(result["property_service_ready_verified"])
            for bad in (good.replace(RESTORECON_ENTRY,b""),good+RESTORECON_ENTRY+b"\n",
                        good.replace(APEX_ALIAS,b"bad"),good.replace(STOCK_APEX_TOKEN.encode(),b"other"),
                        good.replace(mark,RESTORECON_ENTRY).replace(RESTORECON_ENTRY+b"\n"+RESTORECON_ENTRY,RESTORECON_ENTRY+b"\n"+mark),
                        good.replace(RESTORECON_ENTRY,b'init: mount("tmpfs", "/apex", ...) failed.: Permission denied\n'+RESTORECON_ENTRY),
                        good.replace(RESTORECON_ENTRY,b"init: InitFatalReboot: signal 6\n"+RESTORECON_ENTRY)):
                with self.assertRaises(ValueError):
                    inspect_stock_apex_checkpoint(bad,fp)


    def test_post_service_checkpoint_is_not_socket_readiness(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_post_service,RESTORECON_ENTRY,
            STOCK_FILE_CONTEXT_TOKEN,POST_SERVICE_DONE,POST_SERVICE_FAIL,PROPERTY_SOCKET_CREATED)
        cmd=b"Kernel command line: "+STOCK_FILE_CONTEXT_TOKEN.encode()+b"\n"
        prefix=cmd+RESTORECON_ENTRY+b"\n"
        socket_logs=b"\n".join(PROPERTY_SOCKET_CREATED)+b"\n"
        start=prefix+socket_logs
        with patch("r800_wear51_boot_defaults.inspect_stock_apex_checkpoint",return_value={"android_init_started":True}):
            for marker in (POST_SERVICE_DONE,POST_SERVICE_FAIL+b": No such file or directory"):
                result=inspect_stock_post_service(start+marker+b"\n","fixture")
                self.assertTrue(result["original_start_property_service_return_observed"])
                self.assertTrue(result["original_property_socket_creation_logs_verified"])
                self.assertFalse(result["original_property_socket_runtime_labels_verified"])
                self.assertFalse(result["property_protocol_roundtrip_verified"])
                self.assertFalse(result["property_service_ready_verified"])
            for bad in (start,prefix+POST_SERVICE_DONE+b"\n",
                        prefix+PROPERTY_SOCKET_CREATED[0]+b"\n"+POST_SERVICE_DONE+b"\n",
                        start.replace(b"mode 660",b"mode 666")+POST_SERVICE_DONE+b"\n",
                        start.replace(b"group 1000",b"group 0")+POST_SERVICE_DONE+b"\n",
                        start+PROPERTY_SOCKET_CREATED[0]+b"\n"+POST_SERVICE_DONE+b"\n",
                        cmd+socket_logs+RESTORECON_ENTRY+b"\n"+POST_SERVICE_DONE+b"\n",
                        prefix+POST_SERVICE_DONE+b"\n"+socket_logs,
                        start+POST_SERVICE_DONE+b"\n"+POST_SERVICE_DONE+b"\n",
                        start+b"init: start_property_service socket creation failed: Permission denied\n"+POST_SERVICE_DONE+b"\n",
                        start+b"selinux: No path given to file labeling backend\n"+POST_SERVICE_DONE+b"\n",
                        start+b"init: epoll_ctl failed to add fd: Bad file descriptor\n"+POST_SERVICE_DONE+b"\n",
                        cmd+POST_SERVICE_DONE+b"\n"+RESTORECON_ENTRY+b"\n"):
                with self.assertRaises(ValueError):
                    inspect_stock_post_service(bad,"fixture")

    def test_boot_script_missing_checkpoint_is_not_parse_success(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_boot_script,POST_SERVICE_DONE,
            BOOT_SCRIPT_PARSE,BOOT_SCRIPT_MISSING)
        fork=b"init: Forked subcontext for 'u:r:vendor_init:s0' with pid 31"
        good=b"\n".join((POST_SERVICE_DONE,fork,BOOT_SCRIPT_PARSE,BOOT_SCRIPT_MISSING))+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_post_service",return_value={"android_init_started":True}):
            result=inspect_stock_boot_script(good,"fixture")
            self.assertTrue(result["original_boot_script_missing_observed"])
            self.assertEqual(result["original_vendor_subcontext_pid"],31)
            self.assertFalse(result["original_boot_script_parsed_verified"])
            self.assertFalse(result["property_service_ready_verified"])
            for bad in (good.replace(fork,b""),good.replace(b"pid 31",b"pid 1"),
                        good.replace(BOOT_SCRIPT_MISSING,b""),good+BOOT_SCRIPT_MISSING+b"\n",
                        good.replace(BOOT_SCRIPT_PARSE,BOOT_SCRIPT_MISSING),
                        good.replace(BOOT_SCRIPT_PARSE,b"init: InitFatalReboot: signal 6\n"+BOOT_SCRIPT_PARSE),
                        b"\n".join((POST_SERVICE_DONE,BOOT_SCRIPT_PARSE,fork,BOOT_SCRIPT_MISSING))):
                with self.assertRaises(ValueError):
                    inspect_stock_boot_script(bad,"fixture")

    def test_empty_original_file_context_is_not_invented(self):
        from r800_wear51_property_intake import file_context_member
        from r800_wear51_sm_labeled_image import sha
        path="/etc/selinux/product_file_contexts"
        row={"bytes":0,"sha256":sha(b""),"status":"ORIGINAL_EMPTY_TEXT_ONLY",
             "entry":{"bytes":0,"type":"regular","inode":82}}
        record={"status":"ORIGINAL_PARTITION_POLICY_METADATA_ONLY",
                "roots":{"/etc/selinux":{"members":{path:row}}}}
        self.assertEqual(file_context_member(record,"product"),(path,row))
        row["sha256"]="a"*64
        with self.assertRaises(ValueError):
            file_context_member(record,"product")


    def test_exact_boringssl_alias_command_accepts_dotted_name_only(self):
        from r800_wear51_boot_defaults import rc_alias_command
        from r800_wear51_boot_script import BORINGSSL_ALIAS,BORINGSSL_TARGET_NAME
        raw=BORINGSSL_TARGET_NAME.encode("ascii")
        row={"symlink_target":BORINGSSL_TARGET_NAME,"bytes":len(raw),"sha256":sha(raw),"mode":0o777}
        self.assertEqual(rc_alias_command(BORINGSSL_ALIAS,row,raw),
                         "symlink "+BORINGSSL_ALIAS+" "+BORINGSSL_TARGET_NAME)
        for target in ("../"+BORINGSSL_TARGET_NAME,"/system/"+BORINGSSL_TARGET_NAME,
                       "init.other.rc","init.boringssl.zygote64_32.rc\nwrite other file",
                       "init.boringssl.zygote64_32.rc "):
            data=target.encode("ascii")
            with self.assertRaises(ValueError):
                rc_alias_command(BORINGSSL_ALIAS,{**row,"symlink_target":target,
                                 "bytes":len(data),"sha256":sha(data)},data)
        for path,metadata,data in (("/other.rc",row,raw),
                                   (BORINGSSL_ALIAS,{**row,"sha256":"a"*64},raw),
                                   (BORINGSSL_ALIAS,{**row,"mode":0o755},raw),
                                   (BORINGSSL_ALIAS,row,b"wrong")):
            with self.assertRaises(ValueError):
                rc_alias_command(path,metadata,data)


    def test_root_env_parser_entry_is_not_parse_completion(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_root_env_parse,POST_SERVICE_DONE,
            BOOT_SCRIPT_PARSE,BOOT_SCRIPT_MISSING,ROOT_ENV_PARSE)
        fork=b"init: Forked subcontext for 'u:r:vendor_init:s0' with pid 31"
        good=b"\n".join((POST_SERVICE_DONE,fork,BOOT_SCRIPT_PARSE,ROOT_ENV_PARSE))+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_post_service",return_value={"android_init_started":True}):
            result=inspect_stock_root_env_parse(good,"fixture")
            self.assertTrue(result["original_root_env_parse_attempt_observed"])
            for key in ("original_boot_script_parsed_verified","effective_root_import_verified",
                        "root_environment_actions_executed_verified","service_start_absence_verified","safe_to_flash"):
                self.assertFalse(result[key])
            for bad in (good.replace(ROOT_ENV_PARSE,b""),good+ROOT_ENV_PARSE+b"\n",
                        good.replace(BOOT_SCRIPT_PARSE,BOOT_SCRIPT_MISSING),
                        good.replace(ROOT_ENV_PARSE,b"init: starting service 'zygote'...\n"+ROOT_ENV_PARSE),
                        good+b"init: Unable to read config file '/init.environ.rc': open() failed: No such file or directory\n",
                        b"\n".join((POST_SERVICE_DONE,fork,ROOT_ENV_PARSE,BOOT_SCRIPT_PARSE))):
                with self.assertRaises(ValueError):
                    inspect_stock_root_env_parse(bad,"fixture")


    def test_stock_import_scan_requires_exact_expansion_and_preserves_alias_failure(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_import_scan,BOOT_SCRIPT_PARSE,STOCK_IMPORT_PATHS,
            STOCK_IMPORT_DIRECTORY,stock_import_add,stock_import_parse,stock_import_error)
        paths=STOCK_IMPORT_PATHS
        failures={paths[2]:"No such file or directory",paths[3]:"No such file or directory",
                  paths[6]:"Too many symbolic links encountered"}
        lines=[BOOT_SCRIPT_PARSE]+[stock_import_add(p) for p in paths]
        for p in paths:
            lines.append(stock_import_parse(p))
            if p in failures:
                lines.append(stock_import_error(p,failures[p]))
        lines.append(STOCK_IMPORT_DIRECTORY)
        good=b"\n".join(lines)+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_root_env_parse",return_value={}):
            result=inspect_stock_import_scan(good,"fixture")
            self.assertTrue(result["zygote32_import_path_expansion_observed"])
            self.assertTrue(result["hardware_unknown_import_path_expansion_observed"])
            self.assertTrue(result["original_boringssl_alias_parser_open_rejected"])
            self.assertEqual(result["original_import_failures_observed"],failures)
            self.assertFalse(result["effective_property_values_verified"])
            self.assertFalse(result["import_closure_verified"])
            for bad in (good.replace(stock_import_add(paths[2]),stock_import_add("/init.fake.rc")),
                        good.replace(stock_import_error(paths[6],failures[paths[6]]),b""),
                        good.replace(STOCK_IMPORT_DIRECTORY,b""),
                        good+STOCK_IMPORT_DIRECTORY+b"\n",
                        good.replace(stock_import_parse(paths[4]),stock_import_parse(paths[5])),
                        good.replace(stock_import_parse(paths[0]),b"init: starting service 'zygote'...\n"+stock_import_parse(paths[0])),
                        good.replace(stock_import_parse(paths[0]),stock_import_parse(paths[0])+b"\n"+stock_import_error(paths[0],"Permission denied"))):
                with self.assertRaises(ValueError):
                    inspect_stock_import_scan(bad,"fixture")


    def test_regular_boringssl_variant_is_exact_inventory_delta(self):
        from r800_wear51_boot_defaults import verify_boringssl_regular_delta,boringssl_regular_entry
        from r800_wear51_boot_script import BORINGSSL_ALIAS as a,BORINGSSL_TARGET as b,BORINGSSL_TARGET_NAME as name
        from r800_wear51_boot_defaults import sha
        member={"bytes":392,"mode":0o444,"sha256":"d"*64}
        label={"context":"u:object_r:system_file:s0","xattr_sha256":"e"*64}
        link={"target":name,"target_sha256":sha(name.encode()),"bytes":29,"mode":0o777}
        entry={**member,**label,"private_file":name,"private_xattr":name+".xattr"}
        self.assertEqual(boringssl_regular_entry({a:{**label,"symlink_target":name,
            "bytes":29,"sha256":link["target_sha256"],"mode":0o777},b:entry}),entry)
        original={"status":"PRIVATE_ORIGINAL_INIT_ZYGOTE32_RC_EXT4_READBACK_ONLY",
            "source_sha":"a"*40,"factory_sha256":"b"*64,"base_image_sha256":"c"*64,
            "image_bytes":64*1024**2,"added_paths":[a,b],"source_inode_labels":{a:label,b:label},
            "image_sha256":"1"*64,"symlinks":{a:link},"members":{b:member}}
        variant={**original,"status":"PRIVATE_DERIVED_BORINGSSL_REGULAR_RC_EXT4_READBACK_ONLY",
            "image_sha256":"2"*64,"symlinks":{},"members":{a:member,b:member},
            "all_original_members_readback_verified":True,"base_image_unchanged":True,
            "boringssl_regular_copy_readback_verified":True,"original_rc_symlink_disk_readback_verified":False,
            "android_init_started":False,"import_closure_verified":False,"safe_to_flash":False,
            "boringssl_regular_source_image_sha256":original["image_sha256"]}
        self.assertTrue(verify_boringssl_regular_delta(original,variant))
        for bad in ({**variant,"image_sha256":original["image_sha256"]},
                    {**variant,"members":{a:{**member,"sha256":"f"*64},b:member}},
                    {**variant,"symlinks":{a:link}},{**variant,"safe_to_flash":True}):
            with self.assertRaises(ValueError):
                verify_boringssl_regular_delta(original,bad)

    def test_regular_boringssl_scan_requires_only_two_hardware_failures(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_import_scan,BOOT_SCRIPT_PARSE,STOCK_IMPORT_PATHS,
            STOCK_IMPORT_DIRECTORY,stock_import_add,stock_import_parse,stock_import_error)
        paths=STOCK_IMPORT_PATHS
        lines=[BOOT_SCRIPT_PARSE]+[stock_import_add(p) for p in paths]
        for p in paths:
            lines.append(stock_import_parse(p))
            if p in paths[2:4]:
                lines.append(stock_import_error(p,"No such file or directory"))
        lines.append(STOCK_IMPORT_DIRECTORY)
        good=b"\n".join(lines)+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_root_env_parse",return_value={}):
            result=inspect_stock_import_scan(good,"fixture",boringssl_regular=True)
            self.assertTrue(result["derived_boringssl_regular_parser_entry_observed"])
            self.assertFalse(result["derived_boringssl_regular_parse_completed_verified"])
            self.assertFalse(result["original_boringssl_alias_parser_open_rejected"])
            self.assertFalse(result["import_closure_verified"])
            with self.assertRaises(ValueError):
                inspect_stock_import_scan(good,"fixture")
            with self.assertRaises(ValueError):
                inspect_stock_import_scan(good.replace(STOCK_IMPORT_DIRECTORY,
                    stock_import_error(paths[6],"Too many symbolic links encountered")+b"\n"+STOCK_IMPORT_DIRECTORY),
                    "fixture",boringssl_regular=True)


    def test_inert_root_candidate_scan_only_one_remaining_failure(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_import_scan,BOOT_SCRIPT_PARSE,STOCK_IMPORT_PATHS,
            STOCK_IMPORT_DIRECTORY,stock_import_add,stock_import_parse,stock_import_error)
        paths=STOCK_IMPORT_PATHS
        lines=[BOOT_SCRIPT_PARSE]+[stock_import_add(p) for p in paths]
        for p in paths:
            lines.append(stock_import_parse(p))
            if p==paths[3]:
                lines.append(stock_import_error(p,"No such file or directory"))
        lines.append(STOCK_IMPORT_DIRECTORY)
        good=b"\n".join(lines)+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_root_env_parse",return_value={}):
            result=inspect_stock_import_scan(good,"fixture",boringssl_regular=True,rc_candidate=True)
            self.assertTrue(result["candidate_root_parser_entry_observed"])
            self.assertFalse(result["candidate_root_open_failure_observed"])
            self.assertFalse(result["candidate_root_parse_completed_verified"])
            self.assertEqual(result["original_import_failures_observed"],{paths[3]:"No such file or directory"})
            self.assertFalse(result["safe_to_flash"])
            for kw in ({},{"boringssl_regular":True},{"rc_candidate":True}):
                with self.assertRaises(ValueError):
                    inspect_stock_import_scan(good,"fixture",**kw)
            bad=good.replace(stock_import_parse(paths[2]),stock_import_parse(paths[2])+b"\n"+
                             stock_import_error(paths[2],"Permission denied"))
            with self.assertRaises(ValueError):
                inspect_stock_import_scan(bad,"fixture",boringssl_regular=True,rc_candidate=True)


    def test_inert_root_vendor_scan_requires_no_direct_open_failures(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_import_scan,BOOT_SCRIPT_PARSE,STOCK_IMPORT_PATHS,
            STOCK_IMPORT_DIRECTORY,stock_import_add,stock_import_parse,stock_import_error)
        paths=STOCK_IMPORT_PATHS
        good=b"\n".join([BOOT_SCRIPT_PARSE]+[stock_import_add(p) for p in paths]+
                        [stock_import_parse(p) for p in paths]+[STOCK_IMPORT_DIRECTORY])+b"\n"
        kw=dict(boringssl_regular=True,rc_candidate=True,vendor_candidate=True)
        with patch("r800_wear51_boot_defaults.inspect_stock_root_env_parse",return_value={}):
            result=inspect_stock_import_scan(good,"fixture",**kw)
            self.assertEqual(result["original_import_failures_observed"],{})
            self.assertTrue(result["candidate_vendor_parser_entry_observed"])
            self.assertFalse(result["candidate_vendor_parse_completed_verified"])
            self.assertFalse(result["import_closure_verified"])
            self.assertFalse(result["safe_to_flash"])
            for p in paths:
                bad=good.replace(stock_import_parse(p),stock_import_parse(p)+b"\n"+
                                 stock_import_error(p,"Permission denied"))
                with self.assertRaises(ValueError):
                    inspect_stock_import_scan(bad,"fixture",**kw)
            with self.assertRaises(ValueError):
                inspect_stock_import_scan(good,"fixture",boringssl_regular=True,vendor_candidate=True)


    def test_setup_cgroups_observation_requires_next_action_not_success_claim(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_cgroup_action,CGROUP_ACTION,STOCK_IMPORT_DIRECTORY)
        next_action=b"init: processing action (early-init) from (/system/etc/init/hw/init.rc:1)"
        raw=b"\n".join((STOCK_IMPORT_DIRECTORY,CGROUP_ACTION,
                        b"init: Cgroups support in kernel is not enabled",next_action))+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_import_scan",return_value={}):
            result=inspect_stock_cgroup_action(raw,"fixture")
            self.assertTrue(result["setup_cgroups_action_entry_observed"])
            self.assertTrue(result["kernel_cgroups_disabled_message_observed"])
            self.assertFalse(result["cgroup_setup_runtime_verified"])
            self.assertFalse(result["safe_to_flash"])
            for bad in (raw.replace(next_action,b""),raw.replace(CGROUP_ACTION,b""),
                        raw.replace(next_action,CGROUP_ACTION+b"\n"+next_action)):
                with self.assertRaises(ValueError):
                    inspect_stock_cgroup_action(bad,"fixture")


    def test_root_etc_alias_requires_exact_original_inode(self):
        from r800_wear51_boot_defaults import root_etc_alias_input
        report={"status":"ORIGINAL_HARDWARE_RC_FILENAME_INVENTORY_ONLY","partition":"system",
                "source_sha":"a"*40,"factory_sha256":"b"*64,"safe_to_flash":False,
                "cgroup_config_inventory":{"root_etc_inode":{
                    "status":"SYMLINK_NOT_FOLLOWED","target":"/system/etc","bytes":11}}}
        self.assertEqual(root_etc_alias_input(report,"a"*40,"b"*64),b"/system/etc")
        for target in ("../../system/etc","/vendor/etc","/system/etc/","/"):
            report["cgroup_config_inventory"]["root_etc_inode"].update(target=target,bytes=len(target))
            with self.assertRaises(ValueError):
                root_etc_alias_input(report,"a"*40,"b"*64)


    def test_native_kptr_boundary(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import inspect_stock_kptr_action,KPTR_ACTION
        next_action=b"init: processing action (early-init) from (/system/etc/init/hw/init.rc:1)"
        fatal=b"init: InitFatalReboot: signal 6"
        missing=b"init: Cannot open for reading: /proc/sys/kernel/kptr_restrict"
        with patch("r800_wear51_boot_defaults.inspect_stock_cgroup_action",
                   return_value={"subsequent_init_action":KPTR_ACTION.decode("ascii")}):
            result=inspect_stock_kptr_action(KPTR_ACTION+b"\n"+next_action+b"\n","fixture")
            self.assertTrue(result["kptr_action_following_action_observed"])
            self.assertFalse(result["kptr_restrict_runtime_verified"])
            result=inspect_stock_kptr_action(b"\n".join((KPTR_ACTION,missing,fatal))+b"\n","fixture")
            self.assertTrue(result["kptr_action_fatal_boundary_observed"])
            self.assertTrue(result["kptr_restrict_open_failure_observed"])
            self.assertFalse(result["safe_to_flash"])
            with self.assertRaises(ValueError):
                inspect_stock_kptr_action(KPTR_ACTION+b"\n","fixture")


    def test_early_init_entry_does_not_approve_perf_or_framework(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import (inspect_stock_early_init_entry,PERF_ACTION,
            EARLY_INIT_ACTION,PERF_ENOSYS)
        control={"kptr_action_boundary":PERF_ACTION.decode("ascii"),
                 "kptr_action_following_action_observed":True,"kptr_action_fatal_boundary_observed":False}
        raw=b"\n".join((PERF_ACTION,PERF_ENOSYS,EARLY_INIT_ACTION))+b"\n"
        with patch("r800_wear51_boot_defaults.inspect_stock_kptr_action",return_value=control):
            result=inspect_stock_early_init_entry(raw,"fixture")
            self.assertTrue(result["early_init_action_entry_observed"])
            self.assertTrue(result["perf_event_open_enosys_observed"])
            self.assertFalse(result["perf_event_selinux_verified"])
            self.assertFalse(result["early_init_completed_verified"])
            self.assertFalse(result["zygote_started"])
            self.assertFalse(result["safe_to_flash"])
            for bad in (raw.replace(EARLY_INIT_ACTION,b""),raw.replace(PERF_ENOSYS,b"init: InitFatalReboot: signal 6"),
                        raw.replace(PERF_ENOSYS,b"init: starting service 'unexpected'"),
                        raw+EARLY_INIT_ACTION+b"\n"):
                with self.assertRaises(ValueError):
                    inspect_stock_early_init_entry(bad,"fixture")


    def test_native_perf_boundary_does_not_claim_policy_success(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import inspect_stock_perf_boundary,PERF_ACTION,EARLY_INIT_ACTION,PERF_ENOSYS
        ctrl={"kptr_action_boundary":PERF_ACTION.decode("ascii"),"kptr_action_following_action_observed":True}
        with patch("r800_wear51_boot_defaults.inspect_stock_kptr_action",return_value=ctrl):
            raw=b"\n".join((PERF_ACTION,PERF_ENOSYS,EARLY_INIT_ACTION))+b"\n"
            result=inspect_stock_perf_boundary(raw,"fixture")
            self.assertTrue(result["perf_event_open_enosys_observed"])
            self.assertTrue(result["early_init_action_entry_observed"])
            self.assertFalse(result["perf_event_selinux_verified"])
            fatal=inspect_stock_perf_boundary(PERF_ACTION+b"\ninit: InitFatalReboot: signal 6\n","fixture")
            self.assertTrue(fatal["perf_action_fatal_boundary_observed"])
            self.assertFalse(fatal["early_init_action_entry_observed"])
            self.assertFalse(fatal["safe_to_flash"])
            for bad in (PERF_ACTION+b"\n",PERF_ACTION+b"\n"+PERF_ACTION+b"\n"+EARLY_INIT_ACTION):
                with self.assertRaises(ValueError):
                    inspect_stock_perf_boundary(bad,"fixture")


    def test_early_execution_boundary_distinguishes_service_from_completion(self):
        from unittest.mock import patch
        from r800_wear51_boot_defaults import inspect_stock_early_init_boundary,EARLY_INIT_ACTION
        ctrl={"early_init_action_entry_observed":True,"perf_event_open_enosys_observed":False,
              "perf_action_fatal_boundary_observed":False}
        with patch("r800_wear51_boot_defaults.inspect_stock_perf_boundary",return_value=ctrl):
            for boundary,kind in ((b"init: starting service 'ueventd'...","SERVICE_ATTEMPT"),
                (b"init: processing action (init) from (/system/etc/init/hw/init.rc:50)","NEXT_ACTION"),
                (b"init: InitFatalReboot: signal 6","FATAL")):
                result=inspect_stock_early_init_boundary(EARLY_INIT_ACTION+b"\n"+boundary+b"\n","fixture")
                self.assertEqual(result["early_init_boundary_kind"],kind)
                self.assertFalse(result["early_init_completed_verified"])
                self.assertFalse(result["service_started_verified"])
                self.assertFalse(result["safe_to_flash"])
            with self.assertRaises(ValueError):
                inspect_stock_early_init_boundary(EARLY_INIT_ACTION+b"\n","fixture")
