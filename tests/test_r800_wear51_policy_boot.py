from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_policy_boot as p

class PolicyBoot(unittest.TestCase):
    def test_property_storage_requires_ordered_single_observation(self):
        start=b"r800-sm-prereq: observation-complete\n"
        mkdir=b"r800-property-create: directory-fscreate=PASS child-exit=0\n"
        initial=b"r800-property-dir: initial=u:object_r:properties_device:s0 uid=0 gid=0 mode=0711\n"
        final=b"r800-property-dir: final=properties_device restore=0 mode=0711\n"
        file=b"r800-property-create: file-default-create=PASS child-exit=0\n"
        file_initial=b"r800-property-file: initial=u:object_r:properties_device:s0\n"
        file_final=b"r800-property-file: final=property_info restore=1\n"
        file_evidence=file+file_initial+file_final
        marker=b"r800-property-storage: exit=0\n"
        good=p.inspect_property_storage(start+mkdir+initial+final+file_evidence+marker)
        self.assertTrue(good["property_storage_verified"])
        self.assertTrue(good["property_directory_fscreate_verified"])
        self.assertFalse(good["property_file_fscreate_verified"])
        self.assertTrue(good["property_file_default_create_verified"])
        self.assertTrue(good["property_file_restore_performed"])
        self.assertTrue(good["property_file_label_verified"])
        self.assertFalse(good["property_directory_restore_performed"])
        self.assertFalse(good["property_area_initialized"])
        self.assertFalse(good["property_service_ready_verified"])
        denied=p.inspect_property_storage(start+marker.replace(b"=0",b"=25"))
        self.assertFalse(denied["property_directory_fscreate_verified"])
        self.assertEqual(denied["property_storage_exit"],25)
        denied=p.inspect_property_storage(start+mkdir+initial+final+marker.replace(b"=0",b"=28"))
        self.assertTrue(denied["property_directory_fscreate_verified"])
        self.assertFalse(denied["property_file_default_create_verified"])
        denied=p.inspect_property_storage(start+mkdir+initial+final+file+file_initial+marker.replace(b"=0",b"=31"))
        self.assertTrue(denied["property_file_default_create_verified"])
        self.assertFalse(denied["property_file_label_verified"])
        for bad in (start,start+marker,marker+start,start+mkdir+initial+final+marker,
                    start+mkdir+initial+final.replace(b"restore=0",b"restore=1")+file+marker,
                    start+mkdir+initial+file+final+marker,
                    start+mkdir+initial+final+file+marker,
                    start+mkdir+initial+final+file_evidence+marker+marker,
                    start+mkdir+initial+final+file+file_initial+file_final.replace(b"restore=1",b"restore=0")+marker,
                    start+marker.replace(b"=0",b"=99"),
                    start+p.HEARTBEAT_PREFIX+b"00000001\n"+mkdir+initial+final+file+marker):
            with self.assertRaises(ValueError):
                p.inspect_property_storage(bad)

    def test_property_device_creation_is_separate_from_default(self):
        start=b"r800-sm-prereq: observation-complete\n"
        directory=(b"r800-property-create: directory-fscreate=PASS child-exit=0\n"
                   b"r800-property-dir: initial=u:object_r:properties_device:s0 uid=0 gid=0 mode=0711\n"
                   b"r800-property-dir: final=properties_device restore=0 mode=0711\n")
        file=(b"r800-property-create: file-device-fscreate=PASS child-exit=0\n"
              b"r800-property-file: initial=u:object_r:device:s0\n"
              b"r800-property-file: final=property_info restore=1\n")
        marker=b"r800-property-storage: exit=0\n"
        report=p.inspect_property_storage(start+directory+file+marker,"device")
        self.assertTrue(report["property_storage_verified"])
        self.assertTrue(report["property_file_fscreate_verified"])
        self.assertFalse(report["property_file_default_create_verified"])
        self.assertFalse(report["property_area_initialized"])
        with self.assertRaises(ValueError):
            p.inspect_property_storage(start+directory+file+marker)
        with self.assertRaises(ValueError):
            p.inspect_property_storage(start+directory+file.replace(b"initial=u:object_r:device:s0",b"initial=u:object_r:properties_device:s0")+marker,"device")
        with self.assertRaises(ValueError):
            p.inspect_property_storage(start+directory+file+marker,"arbitrary")

    def test_property_guest_linkage_requires_complete_evidence(self):
        platform=b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt\n"
        disk=platform+b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1\n"
        startup=p.TRANSITION_MARKERS[0]+b"\n"
        storage=b"r800-property-storage: exit=0\n"
        devices=b"r800-property-guest: devices=PASS labels=PASS\n"
        linkage=b"r800-property-guest: linkage=PASS symbols=6 positive-exit=70 negative-exit=71 domain=shell uid=2000\n"
        end=b"r800-property-guest: exit=0\n"
        good=p.inspect_property_guest_linkage(disk+startup+storage+devices+linkage+end)
        self.assertTrue(good["property_guest_linkage_verified"])
        self.assertTrue(good["property_guest_platform_verified_by_pid1"])
        for invalid in (disk.removeprefix(platform),platform+disk,disk.removeprefix(platform)+platform):
            with self.assertRaises(ValueError):
                p.inspect_property_guest_linkage(invalid+startup+storage+devices+linkage+end)
        self.assertEqual(good["property_guest_linkage_domain"],"shell")
        self.assertTrue(good["property_guest_negative_control_verified"])
        self.assertEqual(good["property_guest_linkage_transport"],"waitpid")
        for invalid in (linkage.replace(b"negative-exit=71",b"negative-exit=70"),
                        linkage.replace(b"positive-exit=70",b"positive-exit=0"),
                        linkage.replace(b" negative-exit=71",b"")):
            with self.assertRaises(ValueError):
                p.inspect_property_guest_linkage(disk+startup+storage+devices+invalid+end)
        with self.assertRaises(ValueError):
            p.inspect_property_guest_linkage(disk+startup+storage+devices+linkage.replace(b" domain=shell uid=2000",b"")+end)
        self.assertFalse(good["property_area_initialized"])
        failed=p.inspect_property_guest_linkage(disk+startup+storage+devices+
            b"r800-property-guest: child=exit code=32\nr800-property-guest: exit=8\n")
        self.assertFalse(failed["property_guest_linkage_verified"])
        self.assertFalse(failed["property_guest_negative_control_verified"])
        for bad in (startup+storage+devices+linkage+end,
                    disk+startup+storage+end,
                    disk+startup+storage+devices+linkage+end.replace(b"=0",b"=8"),
                    disk+startup+storage+p.HEARTBEAT_PREFIX+b"00000001\n"+devices+linkage+end):
            with self.assertRaises(ValueError):
                p.inspect_property_guest_linkage(bad)

    def test_writer_label_control_is_not_property_initialization(self):
        linked=b"r800-property-guest: exit=0\n"
        serial=b"r800-property-writer-label: target=serial initial=properties_device errno=13 cleanup=PASS\n"
        debug=b"r800-property-writer-label: target=debug initial=properties_device errno=0 cleanup=PASS\n"
        end=b"r800-property-writer-label: exit=0\n"
        result=p.inspect_property_writer_labels(linked+serial+debug+end)
        self.assertTrue(result["property_writer_label_control_verified"])
        self.assertFalse(result["property_writer_default_relabel_allowed"])
        self.assertEqual(result["property_writer_label_control_outcomes"],{"serial":13,"debug":0})
        self.assertNotIn("property_area_initialized",result)
        self.assertTrue(p.inspect_property_writer_labels(linked+serial.replace(b"errno=13",b"errno=0")+debug+end)["property_writer_default_relabel_allowed"])
        for bad in (linked,linked+serial+end,linked+debug+serial+end,
                    linked+serial+serial+end,serial+linked+debug+end,
                    linked+serial+debug.replace(b"errno=0",b"errno=2")+end,
                    linked+p.HEARTBEAT_PREFIX+b"00000001\n"+serial+debug+end):
            with self.assertRaises(ValueError):
                p.inspect_property_writer_labels(bad)
        self.assertFalse(p.inspect_property_writer_labels(linked+serial+end.replace(b"exit=0",b"exit=4"))["property_writer_label_control_verified"])

    def test_device_label_control_requires_default_comparison_first(self):
        default=b"r800-property-writer-label: exit=0\n"
        serial=b"r800-property-device-label: target=serial initial=device errno=0 cleanup=PASS\n"
        debug=b"r800-property-device-label: target=debug initial=device errno=0 cleanup=PASS\n"
        end=b"r800-property-device-label: exit=0\n"
        result=p.inspect_property_writer_labels(default+serial+debug+end,device=True)
        self.assertTrue(result["property_writer_device_control_verified"])
        self.assertTrue(result["property_writer_device_relabel_allowed"])
        self.assertNotIn("property_area_initialized",result)
        denied=p.inspect_property_writer_labels(default+serial+debug.replace(b"errno=0",b"errno=13")+end,device=True)
        self.assertTrue(denied["property_writer_device_control_verified"])
        self.assertFalse(denied["property_writer_device_relabel_allowed"])
        for bad in (serial+debug+end,default+serial+end,default+debug+serial+end,
                    default+serial.replace(b"initial=device",b"initial=properties_device")+debug+end,
                    default+serial+debug+end+end):
            with self.assertRaises(ValueError):
                p.inspect_property_writer_labels(bad,device=True)

    def test_retained_serial_is_distinct_from_cleanup(self):
        default=b"r800-property-writer-label: exit=0\n"
        serial=(b"r800-property-device-label: target=serial initial=device errno=0 "
                b"cleanup=DENIED_RETAINED unlink_errno=13 tmpfs=1\n")
        debug=b"r800-property-device-label: target=debug initial=device errno=0 cleanup=PASS\n"
        end=b"r800-property-device-label: exit=0\n"
        result=p.inspect_property_writer_labels(default+serial+debug+end,device=True)
        self.assertTrue(result["property_writer_device_control_verified"])
        self.assertTrue(result["property_writer_device_relabel_allowed"])
        self.assertTrue(result["property_writer_serial_retained_in_tmpfs"])
        self.assertTrue(result["property_writer_serial_unlink_denied"])
        self.assertFalse(result["property_writer_device_cleanup_complete"])
        self.assertNotIn("property_area_initialized",result)
        for bad in (serial.replace(b"tmpfs=1",b"tmpfs=0"),
                    serial.replace(b"unlink_errno=13",b"unlink_errno=1"),
                    serial.replace(b"errno=0",b"errno=13"),
                    serial.replace(b"target=serial",b"target=debug"),serial+serial):
            with self.assertRaises(ValueError):
                p.inspect_property_writer_labels(default+bad+debug+end,device=True)
        with self.assertRaises(ValueError):
            p.inspect_property_writer_labels(default+serial+end,device=True)

    def test_dynamic_writer_entry_is_separate_from_property_area(self):
        platform=b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt\n"
        disk=b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1\n"
        nodes=b"r800-property-writer-devices: nodes=PASS null=1 urandom=1\n"
        verified=b"r800-property-writer-devices: init-verified=PASS null=1 urandom=1\n"
        transition=nodes+b"\n".join(p.TRANSITION_MARKERS)+b"\n"+verified
        entry=b"r800-property-writer-entry: PASS pid=1 abi=arm domain=init uid=0 symbols=6 area=not-initialized\n"
        result=p.inspect_property_writer_entry(platform+disk+transition+entry)
        self.assertTrue(result["property_writer_entry_verified"])
        self.assertTrue(result["property_writer_early_device_labels_verified"])
        self.assertTrue(result["property_writer_early_device_open_verified"])
        self.assertFalse(result["property_area_initialized"])
        self.assertFalse(result["property_service_ready_verified"])
        for bad in (disk+transition+entry,platform+disk+entry+transition,
                    platform+disk+transition.replace(nodes,b"")+entry,
                    platform+disk+transition.replace(verified,verified+verified)+entry,
                    platform+disk+transition.replace(verified,b"")+entry,
                    platform+disk+transition+entry+entry,
                    platform+disk+transition+entry.replace(b"pid=1",b"pid=2"),
                    platform+disk+transition+entry.replace(b"domain=init",b"domain=shell"),
                    platform+disk+transition+entry+b"r800-property-storage: exit=0\n",
                    platform+disk+transition+p.HEARTBEAT_PREFIX+b"00000001\n"+entry):
            with self.assertRaises(ValueError):
                p.inspect_property_writer_entry(bad)

    def test_property_area_requires_complete_live_evidence(self):
        prefix=(b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt\n"
                b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1\n"
                b"r800-property-writer-devices: nodes=PASS null=1 urandom=1\n"+
                b"\n".join(p.TRANSITION_MARKERS)+b"\n"
                b"r800-property-writer-devices: init-verified=PASS null=1 urandom=1\n"
                b"r800-property-writer-entry: PASS pid=1 abi=arm domain=init uid=0 symbols=6 area=not-initialized\n")
        call=b"r800-property-area-call: rc=0 errno=0 fscreate-reset=1\n"
        area=b"r800-property-area: PASS contexts=393 serial=1 labels=1 probe=absent socket=absent\n"
        result=p.inspect_property_writer_area(prefix+call+area)
        self.assertTrue(result["property_area_initialized"])
        self.assertEqual(result["property_area_context_count"],393)
        self.assertFalse(result["property_service_ready_verified"])
        for bad in (prefix+area,prefix+call,prefix+area+call,
                    prefix+call.replace(b"rc=0",b"rc=-1")+area,
                    prefix+call.replace(b"fscreate-reset=1",b"fscreate-reset=0")+area,
                    prefix+call+area.replace(b"contexts=393",b"contexts=392"),
                    prefix+call+area+area):
            with self.assertRaises(ValueError):
                p.inspect_property_writer_area(bad)
        with self.assertRaises(ValueError):
            p.inspect_property_writer_entry(prefix+call+area)

    def test_property_lifecycle_requires_three_ordered_fresh_readers(self):
        prefix=(b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt\n"
                b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1\n"
                b"r800-property-writer-devices: nodes=PASS null=1 urandom=1\n"+
                b"\n".join(p.TRANSITION_MARKERS)+b"\n"
                b"r800-property-writer-devices: init-verified=PASS null=1 urandom=1\n"
                b"r800-property-writer-entry: PASS pid=1 abi=arm domain=init uid=0 symbols=6 area=not-initialized\n"
                b"r800-property-area-call: rc=0 errno=0 fscreate-reset=1\n"
                b"r800-property-area: PASS contexts=393 serial=1 labels=1 probe=absent socket=absent\n")
        readers=[f"r800-property-lifecycle-reader: phase={i} exit={90+i}\n".encode() for i in range(3)]
        end=b"r800-property-lifecycle: PASS add=1 update=1 serial-before=10 serial-after=12 readers=3 labels=1 socket=absent\n"
        good=prefix+b"".join(readers)+end
        result=p.inspect_property_lifecycle(good)
        self.assertTrue(result["property_lifecycle_verified"])
        self.assertTrue(result["property_read_fresh_exec_verified"])
        self.assertFalse(result["property_service_ready_verified"])
        for bad in (prefix+b"".join(readers[:2])+end,
                    prefix+b"".join(reversed(readers))+end,
                    good.replace(b"exit=92",b"exit=0"),
                    good.replace(b"serial-after=12",b"serial-after=10"),
                    good.replace(b"serial-after=12",b"serial-after=4294967296"),
                    good+end, prefix+end+b"".join(readers)):
            with self.assertRaises(ValueError):
                p.inspect_property_lifecycle(bad)
        with self.assertRaises(ValueError):
            p.inspect_property_writer_area(good)

    def test_property_wait_requires_timeout_and_ordered_change_evidence(self):
        prefix=(b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt\n"
                b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1\n"
                b"r800-property-writer-devices: nodes=PASS null=1 urandom=1\n"+
                b"\n".join(p.TRANSITION_MARKERS)+b"\n"
                b"r800-property-writer-devices: init-verified=PASS null=1 urandom=1\n"
                b"r800-property-writer-entry: PASS pid=1 abi=arm domain=init uid=0 symbols=6 area=not-initialized\n"
                b"r800-property-area-call: rc=0 errno=0 fscreate-reset=1\n"
                b"r800-property-area: PASS contexts=393 serial=1 labels=1 probe=absent socket=absent\n"+
                b"".join(f"r800-property-lifecycle-reader: phase={i} exit={90+i}\n".encode() for i in range(3))+
                b"r800-property-lifecycle: PASS add=1 update=1 serial-before=10 serial-after=12 readers=3 labels=1 socket=absent\n")
        timeout=b"r800-property-wait-reader: phase=timeout exit=93\n"
        update=b"r800-property-wait: update-issued old=12 new=14\n"
        change=b"r800-property-wait-reader: phase=change exit=94\n"
        final=b"r800-property-wait: PASS timeout=1 changed=1 serial-before=12 serial-after=14 readers=2 labels=1 socket=absent\n"
        good=prefix+timeout+update+change+final
        result=p.inspect_property_wait(good)
        socket=(b"r800-property-socket: listen=PASS mode=0666 uid=0 gid=0 label=property_socket reset=1\n"
                b"r800-property-socket: peer=PASS uid=2000 gid=2000 domain=shell child-exit=95\n"
                b"r800-property-socket: PASS connect=1 peercred=1 peersec=1 cleanup=1 property-unchanged=1 protocol=not-tested\n")
        transport=p.inspect_property_socket(good+socket)
        self.assertTrue(transport["property_socket_transport_verified"])
        self.assertFalse(transport["property_socket_protocol_verified"])
        self.assertFalse(transport["property_service_ready_verified"])
        protocol=(b"r800-property-protocol: phase=allow cmd=131073 status=0 child-exit=96\n"
                  b"r800-property-protocol: phase=reject cmd=131073 status=20 child-exit=97\n"
                  b"r800-property-protocol: PASS version=2 serial-before=14 serial-after=16 reject-unchanged=1 cleanup=1 fixture=1\n")
        # Later-stage markers must not be accepted by an earlier-stage parser,
        # even if the intervening stage is entirely missing.
        entry=prefix.split(b"r800-property-area-call:",1)[0]
        area=prefix.split(b"r800-property-lifecycle-reader:",1)[0]
        stages=((p.inspect_property_writer_entry,entry,(area[len(entry):],prefix[len(area):],timeout,socket,protocol)),
                (p.inspect_property_writer_area,area,(prefix[len(area):],timeout,socket,protocol)),
                (p.inspect_property_lifecycle,prefix,(timeout,socket,protocol)),
                (p.inspect_property_wait,good,(socket,protocol)),
                (p.inspect_property_socket,good+socket,(protocol,)))
        for parser,valid,foreign_markers in stages:
            parser(valid)
            for foreign in foreign_markers:
                for mixed in (valid+foreign,foreign+valid):
                    with self.subTest(stage=parser.__name__,marker=foreign.splitlines()[0]):
                        with self.assertRaises(ValueError):
                            parser(mixed)
        result_protocol=p.inspect_property_protocol(good+socket+protocol)
        self.assertTrue(result_protocol["property_socket_protocol_verified"])
        self.assertTrue(result_protocol["property_protocol_fixture_only"])
        self.assertFalse(result_protocol["property_service_ready_verified"])
        for bad in (protocol.replace(b"status=20",b"status=0"),
                    protocol.replace(b"serial-before=14",b"serial-before=12"),
                    protocol.replace(b"reject-unchanged=1",b"reject-unchanged=0"),
                    protocol.replace(b"fixture=1",b"fixture=0"),protocol+protocol):
            with self.assertRaises(ValueError):
                p.inspect_property_protocol(good+socket+bad)
        with self.assertRaises(ValueError):
            p.inspect_property_socket(good+socket+protocol)
        for bad in (socket.replace(b"child-exit=95",b"child-exit=0"),
                    socket.replace(b"uid=2000",b"uid=0"),socket.replace(b"peersec=1",b"peersec=0"),
                    socket.replace(b"cleanup=1",b"cleanup=0"),socket+socket):
            with self.assertRaises(ValueError):
                p.inspect_property_socket(good+bad)
        with self.assertRaises(ValueError):
            p.inspect_property_wait(good+socket)
        self.assertTrue(result["property_wait_verified"])
        self.assertTrue(result["property_wait_timeout_verified"])
        self.assertFalse(result["property_service_ready_verified"])
        for bad in (prefix+update+change+final,prefix+timeout+change+update+final,
                    good.replace(b"exit=94",b"exit=0"),good.replace(b"new=14",b"new=12"),
                    good.replace(b"old=12",b"old=11"),good+final,
                    prefix+timeout+update+change+final.replace(b"serial-after=14",b"serial-after=15")):
            with self.assertRaises(ValueError):
                p.inspect_property_wait(bad)
        with self.assertRaises(ValueError):
            p.inspect_property_lifecycle(good)

    def test_device_label_failure_preserves_stage_without_claiming_success(self):
        default=b"r800-property-writer-label: exit=0\n"
        fail=(b"r800-property-device-label: target=serial failure child=0 label=1 metadata=1 "
              b"stat_errno=0 unlink_errno=13 after_errno=0\n")
        end=b"r800-property-device-label: exit=4\n"
        result=p.inspect_property_writer_labels(default+fail+end,device=True)
        self.assertFalse(result["property_writer_device_control_verified"])
        self.assertFalse(result["property_writer_device_relabel_allowed"])
        self.assertEqual(result["property_writer_device_failure"]["unlink_errno"],13)
        self.assertEqual(result["property_writer_device_failure"]["child_exit"],0)
        self.assertEqual(result["property_writer_device_control_outcomes"],{})
        for bad in (fail.replace(b"child=0",b"child=256"),
                    fail.replace(b"stat_errno=0",b"stat_errno=13"),
                    fail.replace(b"unlink_errno=13 after_errno=0",b"unlink_errno=0 after_errno=2"),
                    fail.replace(b"target=serial",b"target=debug"),fail+fail):
            with self.assertRaises(ValueError):
                p.inspect_property_writer_labels(default+bad+end,device=True)
        with self.assertRaises(ValueError):
            p.inspect_property_writer_labels(default+fail+end.replace(b"exit=4",b"exit=0"),device=True)

    def test_property_guest_exec_errno_is_failure_only(self):
        prefix=(b"r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt\n"
                b"r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1\n"+
                p.TRANSITION_MARKERS[0]+b"\nr800-property-storage: exit=0\n")
        devices=b"r800-property-guest: devices=PASS labels=PASS\n"
        child=b"r800-property-guest: child=exit code=81 errno=13\n"
        end=b"r800-property-guest: exit=8\n"
        result=p.inspect_property_guest_linkage(prefix+devices+child+end)
        self.assertEqual(result["property_guest_exec_errno"],13)
        self.assertFalse(result["property_guest_linkage_verified"])
        self.assertFalse(result["property_area_initialized"])
        for bad in (child.replace(b"errno=13",b"errno=0"),
                    child.replace(b"errno=13",b"errno=4096"),
                    child.replace(b"code=81",b"code=32"),child+child):
            with self.assertRaises(ValueError):
                p.inspect_property_guest_linkage(prefix+devices+bad+end)
        for bad in (prefix+child+end,prefix+devices+child+end.replace(b"=8",b"=0")):
            with self.assertRaises(ValueError):
                p.inspect_property_guest_linkage(bad)

    def test_property_guest_transition_and_storage_rules_are_independent(self):
        from r800_wear51_property_intake import PROPERTY_DEVICE_FILE_RULES
        shell={("init","init","process","setexec"),("init","shell","process","transition"),
               ("init","shell_exec","file","execute"),("shell","shell_exec","file","entrypoint")}
        base=set(p.TRANSITION_ALLOW_CHECKS[:5])|p.UEVENTD_REQUIRED_RULES|p.DEV_ROOT_REQUIRED_RULES
        missing=("shell","shell_exec","file","entrypoint")
        def checks(rules):
            return [dict(zip(("source","target","class","permission"),r),
                         unconditional_rule_observed=True) for r in rules]
        raw=b"original policy"
        pin=p.sha(raw)
        inv={"source_sha":"s","factory_sha256":"f"}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            contexts=root/"original-plat-file-contexts"
            contexts.write_bytes(b"/dev/binder -c u:object_r:binder_device:s0\n")
            info=root/"property_info"
            info.write_bytes(b"x"*24)
            info_pin=p.sha(info.read_bytes())
            property_report={"source_sha":"s","factory_sha256":"f",
                "property_info":{"status":"AOSP15_PROPERTY_INFO_SERIALIZED_ONLY",
                    "property_info_bytes":24,"property_info_sha256":info_pin},
                "property_policy_preflight":{"policy_sha256":pin,
                    "rules":checks(PROPERTY_DEVICE_FILE_RULES)}}
            prior={"status":"REVIEW_REQUIRED","property_storage_exit":31,
                "property_file_initial_context":"u:object_r:properties_device:s0",
                "property_file_default_create_verified":True,"enforcing_verified":True,
                "source_sha":"s","policy_sha256":pin,"property_info_sha256":info_pin}
            labels={"/dev/__properties__":"u:object_r:properties_device:s0",
                    "/dev/__properties__/property_info":"u:object_r:property_info:s0"}
            def run(rules):
                permissions={"status":"ORIGINAL_INIT_POLICY_RULES_OBSERVED_ONLY",
                    "source_sha":"s","factory_sha256":"f","policy_sha256":pin,
                    "checks":checks(rules),"transitions":[{"source":"kernel","executable":"init_exec",
                        "target":"init","direct_transition_observed":True}]}
                return p.experiment_init_transition(inv,root,root,permissions,
                    profile="compat-policy-block",sm_prerequisites=True,ueventd_creation=True,
                    dev_root_label=True,property_input=(property_report,info),
                    property_create_mode="device",property_control=prior,
                    property_payload=({},root/"not-a-real-image",{}))
            with patch.object(p,"verified_blob",return_value=raw), \
                 patch.object(p,"verified_transition_contexts",return_value={
                     "platform_file_contexts_sha256":p.sha(contexts.read_bytes())}), \
                 patch.object(p,"original_dev_root_context",return_value="u:object_r:device:s0"), \
                 patch.object(p,"verify_baseline",return_value="kernel"), \
                 patch.object(p,"read_bounded_json",return_value={}), \
                 patch("r800_wear51_sm_disk_transport.verify_config"), \
                 patch("r800_wear51_sm_labeled_image.resolve_labels",return_value=labels), \
                 patch.object(p,"observe_boot") as boot:
                good=run(base|shell)
                self.assertEqual(good["missing_property_guest_shell_rules"],[])
                self.assertFalse(good["property_guest_init_execute_no_trans_observed"])
                self.assertEqual(good["reason"],"Same-head original storage and property payload evidence required")
                property_report["property_policy_preflight"]["rules"]+=checks({missing})
                bad=run((base|shell)-{missing})
                self.assertEqual(bad["missing_property_guest_shell_rules"],[list(missing)])
                self.assertEqual(bad["reason"],"Original init-to-shell transition rules not verified")
                boot.assert_not_called()

    def test_hash_and_binding_required_before_launch(self):
        raw=struct.pack("<II",0xf97cff8c,8)+b"SE Linux"+struct.pack("<IIII",30,1,8,7)
        inv={"source_sha":"s","factory_sha256":"f","safe_to_flash":False,
             "incomplete_policy_partitions":[],"precompiled_binding":{
             "status":"ORIGINAL_PRECOMPILED_PARTITION_IDS_MATCH_ONLY","partition_ids_matched":True,
             "partition_ids":{k:{"matched":True} for k in ("system","system_ext","product")},
             "original_policy":{"sha256":p.sha(raw)}}}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"original-policy").write_bytes(raw)
            self.assertEqual(p.verified_blob(inv,root),raw)
            (root/"original-policy").write_bytes(raw+b"x")
            with patch.object(p,"observe_boot") as boot:
                r=p.experiment(inv,root,root)
                boot.assert_not_called()
                self.assertFalse(r["policy_loaded"])
                self.assertFalse(r["safe_to_flash"])
            (root/"original-policy").write_bytes(raw)
            inv["precompiled_binding"]["partition_ids"]["product"]["matched"]=False
            with self.assertRaises(ValueError):
                p.verified_blob(inv,root)

    def test_kernel_audit_separate_from_live_gate(self):
        startup=b"Run /init as init process\n"+p.EXPECTED.rstrip(b"\n")+b"\n"
        load=b"audit: type=1403 audit(0.280:2): auid=4294967295 ses=4294967295 lsm=selinux res=1\n"
        denial=(b'audit: type=1400 audit(0.288:3): avc:  denied " {" write" } for " '
                b'pid=1 comm="init" path="/dev/console" dev="rootfs" ino=1035 '
                b'scontext=u:r:kernel:s0 tcontext=u:object_r:rootfs:s0 tclass=chr_file permissive=0\n')
        positive=p.inspect_kernel_policy_audit(startup+load+denial)
        self.assertTrue(positive["kernel_policy_load_audit_observed"])
        self.assertTrue(positive["kernel_enforcing_console_denial_observed"])
        self.assertTrue(positive["postload_console_blocked"])
        for bad in (load+startup+denial,startup+load+load+denial,
                    startup+load.replace(b"res=1",b"res=0")+denial):
            self.assertFalse(p.inspect_kernel_policy_audit(bad)["kernel_policy_load_audit_observed"])
        for bad in (startup+load+denial.replace(b"permissive=0",b"permissive=1"),
                    startup+load+denial.replace(b"pid=1 ",b"pid=2 "),
                    startup+denial+load,startup+load+denial.replace(b"/dev/console",b"/dev/null")):
            self.assertFalse(p.inspect_kernel_policy_audit(bad)["kernel_enforcing_console_denial_observed"])
        self.assertFalse(p.inspect_kernel_policy_audit(startup+load+denial+p.HEARTBEAT_PREFIX+b"00000001\n")["postload_console_blocked"])
        with self.assertRaises(ValueError):
            p.inspect_kernel_policy_audit(startup+load+denial+b"Kernel panic\n")

    def test_devtmpfs_marker_requires_preload_sequence(self):
        startup=p.EXPECTED.rstrip(b"\n")+b"\n"
        marker=p.CONSOLE_MARKER+b"\n"
        self.assertTrue(p.inspect_devtmpfs_console(startup+marker)["devtmpfs_console_reopened_reported"])
        for bad in (startup,marker+startup,startup+marker+marker,
                    startup+marker.replace(b"ready",b"failed"),
                    startup+b"r800-stock-policy: load=PASS enforce=1\n"+marker,
                    startup+b"audit: type=1403 audit(1.0:1): lsm=selinux res=1\n"+marker):
            with self.assertRaises(ValueError):
                p.inspect_devtmpfs_console(bad)

    def test_exact_console_context(self):
        good=b"/dev/console u:object_r:console_device:s0\n"
        self.assertEqual(p.exact_console_rule(good),"u:object_r:console_device:s0")
        self.assertEqual(p.exact_console_rule(good.replace(b" u:",b" -c u:")),"u:object_r:console_device:s0")
        for bad in (b"/dev/console.* u:object_r:console_device:s0\n",good+good,
                    good.replace(b"console_device",b"device"),good.replace(b" u:",b" -d u:")):
            with self.assertRaises(ValueError):
                p.exact_console_rule(bad)

    def test_labeled_console_marker_and_devtmpfs_denial(self):
        marker=p.CONSOLE_MARKER+b"\n"
        load=b"r800-stock-policy: load=PASS enforce=1\n"
        self.assertTrue(p.inspect_label_marker(marker+p.LABEL_MARKER+b"\n"+load)["console_relabel_verified"])
        for bad in (marker+load,marker+load+p.LABEL_MARKER+b"\n",
                    marker+p.LABEL_MARKER+b"\n"+p.LABEL_MARKER+b"\n"+load):
            with self.assertRaises(ValueError):
                p.inspect_label_marker(bad)
        audit=(b"Run /init as init process\n"+p.EXPECTED.rstrip(b"\n")+b"\n"
               b"audit: type=1403 audit(1.0:1): lsm=selinux res=1\n"
               b'audit: type=1400 audit(1.1:2): avc:  denied " {" write" } for " '
               b'pid=1 comm="init" path="/dev/console" dev="devtmpfs" ino=1033 '
               b'scontext=u:r:kernel:s0 tcontext=u:object_r:device:s0 tclass=chr_file permissive=0\n')
        result=p.inspect_kernel_policy_audit(audit)
        self.assertTrue(result["postload_console_blocked"])
        self.assertEqual(result["kernel_console_denial_contexts"],["device"])

    def test_unconditional_policy_queries(self):
        lines=["allow domain init_exec:file { read execute };",
               "allow kernel init_exec:file execute; [ enabled ]:True",
               "allow domain init_exec:file read;",
               "allow domain init_exec:dir execute;"]
        self.assertEqual(p.unconditional_allow(lines,"file","execute"),lines[:1])
        self.assertEqual(p.unconditional_allow(lines,"file","entrypoint"),[])
        rules=["type_transition kernel init_exec:process init;",
               "type_transition kernel init_exec:process init; [ flag ]:True",
               "type_transition kernel init_exec:process other;"]
        self.assertEqual(p.unconditional_transition(rules,"kernel","init_exec","init"),rules[:1])

    def test_relabel_panic_not_live_success(self):
        startup=b"Run /init as init process\n"+p.EXPECTED.rstrip(b"\n")+b"\n"+p.CONSOLE_MARKER+b"\n"
        load=b"audit: type=1403 audit(0.276:2): auid=4294967295 ses=4294967295 lsm=selinux res=1\n"
        denial=(b'audit: type=1400 audit(0.280:3): avc:  denied " {" relabelfrom" } for " '
                b'pid=1 comm="init" name="console" dev="devtmpfs" ino=1033 '
                b'scontext=u:r:kernel:s0 tcontext=u:object_r:device:s0 tclass=chr_file permissive=0\n')
        panic=b"Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000900\n"
        good=p.inspect_relabel_panic(startup+load+denial+panic)
        self.assertTrue(good["pid1_relabel_failure_panic_observed"])
        self.assertNotIn("policy_loaded",good)
        for bad in (startup+load+denial,startup+load+panic+denial,
                    startup+load+denial.replace(b"permissive=0",b"permissive=1")+panic,
                    startup+load+denial+panic.replace(b"0900",b"0800"),
                    startup+load+denial+p.LABEL_MARKER+b"\n"+panic):
            self.assertEqual(p.inspect_relabel_panic(bad),{})

    def test_init_transition_markers(self):
        startup=b"Run /init as init process\n"+p.EXPECTED.rstrip(b"\n")+b"\n"
        a,b,c=p.TRANSITION_MARKERS
        load=b"audit: type=1403 audit(1.0:1): lsm=selinux res=1\n"
        good=startup+a+b"\n"+load+b+b"\n"+c+b"\n"
        self.assertTrue(p.inspect_init_transition(good)["init_domain_entered"])
        for bad in (good.replace(load,b""),good.replace(b"u:r:init:s0",b"u:r:kernel:s0"),
                    good.replace(load,load+load),good+b"\nKernel panic\n",
                    good.replace(b+b"\n",p.HEARTBEAT_PREFIX+b"00000001\n"+b+b"\n")):
            with self.assertRaises(ValueError):
                p.inspect_init_transition(bad)

    def test_exact_init_and_kmsg_context_rules(self):
        path=b"/system/bin/init"
        context=b"u:object_r:init_exec:s0"
        self.assertEqual(p.exact_platform_rule(path+b" "+context+b"\n",path,context),context.decode())
        with self.assertRaises(ValueError):
            p.exact_platform_rule(path+b".* "+context+b"\n",path,context)
        with self.assertRaises(ValueError):
            p.exact_platform_rule(path+b" "+context+b"\n"+path+b" "+context+b"\n",path,context)

    def test_combined_profile_binding(self):
        from r800_qemu_virt_contract import PROPERTY_REQUIRED, PROPERTY_FORBIDDEN, NO_BLOCK_TRANSPORT
        cfg={"status":"VIRT_CONFIG_STATIC_ONLY","profile":"compat-policy",
             "compiled_kernel_sha256":"pin","safe_to_flash":False,
             "arm32_compat_configured":True,"eventfd_configured":True,
             "epoll_configured":True,"property_event_loop_configured":True,
             "required":list(PROPERTY_REQUIRED+("COMPAT",)),
             "disabled":list(PROPERTY_FORBIDDEN+NO_BLOCK_TRANSPORT)}
        self.assertEqual(p.verify_compat_policy_config(cfg,"pin"),cfg)
        for key in ("arm32_compat_configured","eventfd_configured","epoll_configured",
                    "property_event_loop_configured"):
            with self.assertRaises(ValueError):
                p.verify_compat_policy_config(dict(cfg,**{key:False}),"pin")
        for bad in (dict(cfg,profile="compat"),dict(cfg,profile="property"),
                    dict(cfg,required=[]),dict(cfg,disabled=[]),dict(cfg,safe_to_flash=True)):
            with self.assertRaises(ValueError):
                p.verify_compat_policy_config(bad,"pin")
        with self.assertRaises(ValueError):
            p.verify_compat_policy_config(cfg,"different")

    def test_sm_prerequisites_do_not_claim_manager(self):
        end=p.TRANSITION_MARKERS[-1]+b"\n"
        status=b"r800-sm-prereq: selinux-status=PASS version=1 enforcing=1\n"
        binder=b"r800-sm-prereq: binder=PASS version=8\n"
        done=b"r800-sm-prereq: observation-complete\n"
        good=end+status+binder+done
        r=p.inspect_sm_prerequisites(good)
        self.assertTrue(r["selinux_status_page_verified"])
        self.assertTrue(r["init_binder_version_verified"])
        self.assertFalse(r["service_manager_started"])
        self.assertFalse(r["context_manager_registered"])
        r=p.inspect_sm_prerequisites(end+status+b"r800-sm-prereq: binder=FAIL open\n"+done)
        self.assertFalse(r["init_binder_version_verified"])
        for bad in (end+status+done,end+binder+status+done,
                    good.replace(status,status+status),
                    end+status+binder+p.HEARTBEAT_PREFIX+b"00000001\n"+done):
            with self.assertRaises(ValueError):
                p.inspect_sm_prerequisites(bad)

    def test_ueventd_creation_evidence(self):
        status=b"r800-sm-prereq: selinux-status=PASS version=1 enforcing=1\n"
        passed=b"r800-ueventd: create=PASS domain=u:r:ueventd:s0\n"
        failed=b"r800-ueventd: create=FAIL exit=33\n"
        binder=b"r800-sm-prereq: binder=PASS version=8\n"
        done=b"r800-sm-prereq: observation-complete\n"
        self.assertTrue(p.inspect_ueventd_creation(status+passed+binder+done)["ueventd_diagnostic_creation_verified"])
        self.assertFalse(p.inspect_ueventd_creation(status+failed+b"r800-sm-prereq: binder=FAIL label\n"+done)["ueventd_diagnostic_creation_verified"])
        for bad in (status+failed+binder+done,status+binder+passed+done,
                    status+passed+passed+binder+done,
                    status+passed.replace(b"u:r:ueventd:s0",b"u:r:init:s0")+binder+done):
            with self.assertRaises(ValueError):
                p.inspect_ueventd_creation(bad)

    def test_original_dev_root_context(self):
        for raw in (b"/dev u:object_r:device:s0\n",
                    b"/dev(/.*)? u:object_r:device:s0\n",
                    b"/dev -d u:object_r:device:s0\n"):
            self.assertEqual(p.original_dev_root_context(raw),"u:object_r:device:s0")
        for raw in (b"/dev/binder u:object_r:binder_device:s0\n",
                    b"/dev u:object_r:tmpfs:s0\n",
                    b"/dev u:object_r:device:s0\n/dev u:object_r:device:s0\n",
                    b"/dev -c u:object_r:device:s0\n"):
            with self.assertRaises(ValueError):
                p.original_dev_root_context(raw)

    def test_dev_root_label_evidence(self):
        status=b"r800-sm-prereq: selinux-status=PASS version=1 enforcing=1\n"
        passed=b"r800-dev-root: label=PASS context=u:object_r:device:s0\n"
        failed=b"r800-dev-root: label=FAIL\n"
        created=b"r800-ueventd: create=PASS domain=u:r:ueventd:s0\n"
        skipped=b"r800-ueventd: create=FAIL exit=44\n"
        binder=b"r800-sm-prereq: binder=FAIL label\n"
        done=b"r800-sm-prereq: observation-complete\n"
        self.assertTrue(p.inspect_dev_root_label(status+passed+created)["dev_root_label_verified"])
        self.assertFalse(p.inspect_dev_root_label(status+failed+skipped)["dev_root_label_verified"])
        for bad in (status+passed+skipped,status+failed+created,status+created+passed,
                    status+passed+passed+created):
            with self.assertRaises(ValueError):
                p.inspect_dev_root_label(bad)
        self.assertFalse(p.inspect_ueventd_creation(status+failed+skipped+binder+done,
                         dev_root_label=True)["ueventd_diagnostic_creation_verified"])
        with self.assertRaises(ValueError):
            p.inspect_ueventd_creation(status+failed+skipped+binder+done)

if __name__=="__main__":
    unittest.main()
