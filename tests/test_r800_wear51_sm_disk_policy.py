import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build"))
import r800_wear51_sm_disk_policy as m

class DiskPolicyTests(unittest.TestCase):
    def fixture(self,nosuid):
        labels={"/system/bin/servicemanager":"u:object_r:servicemanager_exec:s0",
                m.SERVICE_CONTEXTS:"u:object_r:service_contexts_file:s0"}
        denial=b'audit: type=1400 audit(0.332:9): avc: denied { getattr } for pid=1 comm="init" name="plat_service_contexts" dev="vdb" ino=35 scontext=u:r:init:s0 tcontext=u:object_r:service_contexts_file:s0 tclass=file permissive=0'
        lines=[b"r800-sm-diag-disk: payload=vdb diagnostic=vda ro=1 nosuid="+
               (b"1" if nosuid else b"0")+b" nodev=1 exec=1",m.CANONICAL,m.MOUNT,
               b"r800-wear51-transition: tmpfs-dev=ready",b"r800-sm-prereq: observation-complete",
               denial,m.PREFIX+b" checked=1 denied=1 domain=init enforcing=1"]
        return labels,lines

    def test_exact_effective_labels_and_domain(self):
        labels,lines=self.fixture(False)
        def observation(mask):
            return m.SM_PREFIX+str(mask).encode()+b" diagnostic-only uid=1000"
        heartbeat=m.HEARTBEAT_PREFIX+b"00000001"
        log=lambda mask:b"\n".join(lines+[observation(mask),heartbeat])
        report=m.inspect_disk_labels(log(59),labels,nosuid=False)
        self.assertTrue(report["diagnostic_sm_all_canonical_prerequisites_verified"])
        self.assertTrue(report["guest_selinux_labels_verified"])
        self.assertFalse(report["original_executable_launched"])
        partial=m.inspect_disk_labels(log(35),labels,nosuid=False)
        self.assertTrue(partial["diagnostic_servicemanager_domain_verified"])
        self.assertTrue(partial["diagnostic_sm_binder_version_verified"])
        self.assertFalse(partial["guest_selinux_labels_verified"])
        self.assertFalse(partial["diagnostic_sm_all_canonical_prerequisites_verified"])
        alternate=m.inspect_disk_labels(log(103),labels,nosuid=False)
        self.assertTrue(alternate["guest_selinux_labels_verified"])
        self.assertFalse(alternate["diagnostic_sm_all_canonical_prerequisites_verified"])
        for bad in (lines[1:],lines[:1]+lines[2:],lines[:5]+lines[6:],
                    lines[:5]+[lines[5].replace(b"permissive=0",b"permissive=1")]+lines[6:]):
            with self.assertRaises(ValueError):
                m.inspect_disk_labels(b"\n".join(bad+[observation(59),heartbeat]),labels,nosuid=False)
        for mask in (0,2,128):
            with self.assertRaises(ValueError):
                m.inspect_disk_labels(log(mask),labels,nosuid=False)

    def test_nosuid_negative_control(self):
        labels,lines=self.fixture(True)
        transition=b'audit: type=1400 audit(0.336:10): avc: denied { nosuid_transition } for pid=30 comm="init" scontext=u:r:init:s0 tcontext=u:r:servicemanager:s0 tclass=process2 permissive=0'
        tail=[b"r800-sm-domain: FAIL exit=63",m.HEARTBEAT_PREFIX+b"00000001"]
        report=m.inspect_disk_labels(b"\n".join(lines+[transition]+tail),labels)
        self.assertTrue(report["nosuid_transition_denial_verified"])
        self.assertFalse(report["diagnostic_servicemanager_domain_verified"])
        without=m.inspect_disk_labels(b"\n".join(lines+tail),labels)
        self.assertFalse(without["nosuid_transition_denial_verified"])
        with self.assertRaises(ValueError):
            m.inspect_disk_labels(b"\n".join(lines+[m.SM_PREFIX+b"59 diagnostic-only uid=1000",tail[-1]]),labels)
        with self.assertRaises(ValueError):
            m.inspect_disk_labels(b"\n".join([lines[0].replace(b"nosuid=1",b"nosuid=0")]+lines[1:]+[transition]+tail),labels,nosuid=False)

    def test_original_lifecycle_not_binder_registration(self):
        labels,lines=self.fixture(False)
        lines.insert(2,m.EXEC_LAYOUT)
        lines.insert(0,b"Kernel command line: console=ttyAMA0 printk.devkmsg=on")
        lines.extend([m.SM_PREFIX+b"59 diagnostic-only uid=1000",m.STOCK_FORK,
                      m.STOCK_PREFIX+b" child=alive exe-inode=1 domain=1",
                      m.STOCK_PREFIX+b" cleanup=PASS",m.HEARTBEAT_PREFIX+b"00000001"])
        report=m.inspect_original(b"\n".join(lines))
        self.assertTrue(report["original_executable_launched"])
        self.assertFalse(report["context_manager_registered"])
        self.assertFalse(report["service_manager_started"])
        self.assertFalse(m.inspect_original(b"\n".join(lines[:-3]+[m.STOCK_PREFIX+b" child=signal code=6",lines[-1]]))["original_executable_launched"])
        with self.assertRaises(ValueError):
            m.inspect_original(b"\n".join(lines[:-2]+lines[-1:]))

    def test_original_command_logging_isolated(self):
        args=["qemu-system-aarch64","-append","ro console=ttyAMA0"]
        self.assertEqual(m.original_command(args)[2],"ro console=ttyAMA0 printk.devkmsg=on")
        self.assertEqual(args[2],"ro console=ttyAMA0")
        for bad in (["qemu-system-aarch64"],["qemu","-append"],
                    ["qemu","-append","ro printk.devkmsg=off"]):
            with self.assertRaises(ValueError):
                m.original_command(bad)

    def test_kmsg_comparison_is_independent_of_original_start(self):
        domain=m.SM_PREFIX+b"59 diagnostic-only uid=1000"
        lines=[m.KMSG_SETUP,domain,m.KMSG_CHILD,m.KMSG_PARENT+b"0",m.STOCK_FORK]
        report=m.inspect_kmsg(b"\n".join(lines))
        self.assertTrue(report["diagnostic_sm_kmsg_write_verified"])
        self.assertFalse(report["original_sm_kmsg_write_verified"])
        blocked=m.inspect_kmsg(b"\n".join([lines[0],domain,m.KMSG_PARENT+b"83",m.STOCK_FORK]))
        self.assertFalse(blocked["diagnostic_sm_kmsg_write_verified"])
        for bad in (lines[1:],lines[:2]+lines[3:],
                    lines[:3]+[m.KMSG_PARENT+b"83",m.STOCK_FORK],
                    lines[:2]+[lines[3],lines[2],lines[4]]):
            with self.assertRaises(ValueError):
                m.inspect_kmsg(b"\n".join(bad))

    def test_null_gate(self):
        lines=[m.KMSG_PARENT+b"0",m.NULL_PREFIX+b" create=0 access=0",m.STOCK_FORK]
        self.assertTrue(m.inspect_null(b"\n".join(lines))["diagnostic_sm_null_rw_verified"])
        blocked=[lines[0],m.NULL_PREFIX+b" create=33 access=89"]
        self.assertFalse(m.inspect_null(b"\n".join(blocked))["diagnostic_sm_null_rw_verified"])
        for bad in (lines[:-1],blocked+[m.STOCK_FORK],lines[:1]+[m.NULL_PREFIX+b" create=0 access=89"],lines[1:]):
            with self.assertRaises(ValueError):
                m.inspect_null(b"\n".join(bad))

    def test_urandom_gate_and_failure_evidence(self):
        null=m.NULL_PREFIX+b" create=0 access=0"
        ready=m.URANDOM_PREFIX+b" create=0 access=0"
        self.assertTrue(m.inspect_urandom(b"\n".join([null,ready,m.STOCK_FORK]))["diagnostic_sm_urandom_read_verified"])
        blocked=m.URANDOM_PREFIX+b" create=33 access=94"
        self.assertFalse(m.inspect_urandom(b"\n".join([null,blocked]))["diagnostic_sm_urandom_read_verified"])
        for bad in ([ready,m.STOCK_FORK],[null,ready],[null,blocked,m.STOCK_FORK]):
            with self.assertRaises(ValueError):
                m.inspect_urandom(b"\n".join(bad))
        failures=[{"name":"getrandom","errno":"EAGAIN","pid":34,"seq":52},
                  {"name":"openat","path":"/dev/urandom","errno":"ENOENT","pid":34,"seq":53}]
        trace={"status":"VIRT_ORIGINAL_SM_SYSCALL_TRACE_ONLY","trace_complete_window":True,"failed_syscalls_tail":failures}
        self.assertTrue(m.entropy_failure(trace))
        failures[1]["pid"]=35
        self.assertFalse(m.entropy_failure(trace))

    def test_timerfd_roundtrip_gate(self):
        random=m.URANDOM_PREFIX+b" create=0 access=0"
        timer=m.TIMER_PREFIX+b" roundtrip-exit=0"
        self.assertTrue(m.inspect_timerfd(b"\n".join([random,timer,m.STOCK_FORK]))["diagnostic_sm_timerfd_roundtrip_verified"])
        blocked=m.TIMER_PREFIX+b" roundtrip-exit=96"
        self.assertFalse(m.inspect_timerfd(b"\n".join([random,blocked]))["diagnostic_sm_timerfd_roundtrip_verified"])
        for bad in ([timer,m.STOCK_FORK],[random,timer],[random,blocked,m.STOCK_FORK],[random,m.STOCK_FORK,timer]):
            with self.assertRaises(ValueError):
                m.inspect_timerfd(b"\n".join(bad))

    def test_binder_ping_requires_registration_and_negative_controls(self):
        terminal=m.STOCK_PREFIX+b" child=alive exe-inode=0 domain=0"
        lines=[m.PING_PREFIX+b" before=1",m.STOCK_FORK,m.PID_PREFIX+b" pid=37",
               m.PING_PREFIX+b" during=0",terminal,m.STOCK_PREFIX+b" cleanup=PASS",
               m.PING_PREFIX+b" after=1"]
        original={"original_child_observation":terminal.decode(),"original_child_alive_observed":True}
        trace={"trace_complete_window":True,"binder_context_manager_ioctls":[{"pid":37,"return":0,"seq":12}],
               "event_loop_calls_tail":[{"pid":37,"seq":20}]}
        report=m.inspect_binder_ping(b"\n".join(lines),trace,original)
        self.assertTrue(report["binder_ping_verified"])
        self.assertFalse(report["property_service_ready_verified"])
        for bad in ([lines[0].replace(b"=1",b"=0")]+lines[1:],lines[:-1]+[m.PING_PREFIX+b" after=0"]):
            self.assertFalse(m.inspect_binder_ping(b"\n".join(bad),trace,original)["binder_ping_verified"])
        self.assertFalse(m.inspect_binder_ping(b"\n".join(lines),{**trace,"binder_context_manager_ioctls":[{"pid":38,"return":0,"seq":12}]},original)["binder_ping_verified"])
        with self.assertRaises(ValueError):
            m.inspect_binder_ping(b"\n".join(lines[:-1]),trace,original)

    def test_shell_ping_requires_same_domain_negative_control(self):
        terminal=m.STOCK_PREFIX+b" child=alive exe-inode=0 domain=0"
        shell=b"r800-sm-shell-ping:"
        lines=[m.PING_PREFIX+b" before=1",shell+b" before=1",m.STOCK_FORK,m.PID_PREFIX+b" pid=37",
               m.PING_PREFIX+b" during=4",shell+b" during=0",terminal,m.STOCK_PREFIX+b" cleanup=PASS",
               m.PING_PREFIX+b" after=1",shell+b" after=1"]
        original={"original_child_observation":terminal.decode(),"original_child_alive_observed":True}
        trace={"trace_complete_window":True,"binder_context_manager_ioctls":[{"pid":37,"return":0,"seq":12}],
               "event_loop_calls_tail":[{"pid":37,"seq":20}]}
        report=m.inspect_binder_ping(b"\n".join(lines),trace,original,shell=True)
        self.assertTrue(report["shell_binder_ping_verified"])
        self.assertTrue(report["same_domain_negative_control_verified"])
        self.assertFalse(report["property_service_ready_verified"])
        for index,replacement in ((4,b" during=0"),(5,b" during=4"),(9,b" after=0")):
            bad=list(lines)
            bad[index]=bad[index].split(b":")[0]+b":"+replacement
            self.assertFalse(m.inspect_binder_ping(b"\n".join(bad),trace,original,shell=True)["binder_ping_verified"])
        with self.assertRaises(ValueError):
            m.inspect_binder_ping(b"\n".join(lines[:-1]),trace,original,shell=True)

    def test_shell_interface_requires_exact_phases_and_ping(self):
        terminal=m.STOCK_PREFIX+b" child=alive exe-inode=0 domain=0"
        shell=b"r800-sm-shell-ping:"
        desc=b"r800-sm-shell-interface:"
        lines=[m.PING_PREFIX+b" before=1",shell+b" before=1",desc+b" before=1",
               m.STOCK_FORK,m.PID_PREFIX+b" pid=37",
               m.PING_PREFIX+b" during=4",shell+b" during=0",desc+b" during=0",
               terminal,m.STOCK_PREFIX+b" cleanup=PASS",
               m.PING_PREFIX+b" after=1",shell+b" after=1",desc+b" after=1"]
        original={"original_child_observation":terminal.decode(),"original_child_alive_observed":True}
        trace={"trace_complete_window":True,"binder_context_manager_ioctls":[{"pid":37,"return":0,"seq":12}],
               "event_loop_calls_tail":[{"pid":37,"seq":20}]}
        report=m.inspect_binder_ping(b"\n".join(lines),trace,original,shell=True,interface=True)
        self.assertTrue(report["shell_interface_descriptor_verified"])
        self.assertFalse(report["property_service_ready_verified"])
        for index,replacement in ((2,b" before=0"),(7,b" during=3"),(12,b" after=0"),(5,b" during=0")):
            bad=list(lines)
            bad[index]=bad[index].split(b":")[0]+b":"+replacement
            self.assertFalse(m.inspect_binder_ping(b"\n".join(bad),trace,original,shell=True,interface=True)["shell_interface_descriptor_verified"])
        with self.assertRaises(ValueError):
            m.inspect_binder_ping(b"\n".join(lines[:-1]),trace,original,shell=True,interface=True)
        bad=list(lines)
        bad[6],bad[7]=bad[7],bad[6]
        with self.assertRaises(ValueError):
            m.inspect_binder_ping(b"\n".join(bad),trace,original,shell=True,interface=True)

    def test_shell_list_requires_interface_and_both_priority_replies(self):
        terminal=m.STOCK_PREFIX+b" child=alive exe-inode=0 domain=0"
        shell=b"r800-sm-shell-ping:"
        desc=b"r800-sm-shell-interface:"
        listed=b"r800-sm-shell-list:"
        lines=[m.PING_PREFIX+b" before=1",shell+b" before=1",desc+b" before=1",listed+b" before=1",
               m.STOCK_FORK,m.PID_PREFIX+b" pid=37",
               m.PING_PREFIX+b" during=4",shell+b" during=0",desc+b" during=0",listed+b" during=0",
               terminal,m.STOCK_PREFIX+b" cleanup=PASS",
               m.PING_PREFIX+b" after=1",shell+b" after=1",desc+b" after=1",listed+b" after=1"]
        original={"original_child_observation":terminal.decode(),"original_child_alive_observed":True}
        trace={"trace_complete_window":True,"binder_context_manager_ioctls":[{"pid":37,"return":0,"seq":12}],
               "event_loop_calls_tail":[{"pid":37,"seq":20}]}
        def inspect(rows):
            return m.inspect_binder_ping(b"\n".join(rows),trace,original,shell=True,interface=True,list_services=True)
        for marker,ordinal in ((0,4),(5,5)):
            good=list(lines)
            good[9]=listed+b" during="+str(marker).encode()
            report=inspect(good)
            self.assertTrue(report["shell_list_services_verified"])
            self.assertEqual(report["shell_list_transaction_code"],ordinal)
            self.assertFalse(report["property_service_ready_verified"])
        for index,replacement in ((3,b" before=0"),(8,b" during=3"),(9,b" during=3"),(15,b" after=0")):
            bad=list(lines)
            bad[index]=bad[index].split(b":")[0]+b":"+replacement
            report=inspect(bad)
            self.assertFalse(report["shell_list_services_verified"])
            self.assertIsNone(report["shell_list_transaction_code"])
        with self.assertRaises(ValueError):
            inspect(lines[:-1])
        bad=list(lines)
        bad[8],bad[9]=bad[9],bad[8]
        with self.assertRaises(ValueError):
            inspect(bad)

    def test_shell_lookup_requires_exact_abi_and_controls(self):
        terminal=m.STOCK_PREFIX+b" child=alive exe-inode=0 domain=0"
        shell=b"r800-sm-shell-ping:"
        desc=b"r800-sm-shell-interface:"
        listed=b"r800-sm-shell-list:"
        lookup=b"r800-sm-shell-lookup:"
        lines=[m.PING_PREFIX+b" before=1",shell+b" before=1",desc+b" before=1",listed+b" before=1",lookup+b" before=1",
               m.STOCK_FORK,m.PID_PREFIX+b" pid=37",
               m.PING_PREFIX+b" during=4",shell+b" during=0",desc+b" during=0",listed+b" during=5",lookup+b" during=0",
               terminal,m.STOCK_PREFIX+b" cleanup=PASS",
               m.PING_PREFIX+b" after=1",shell+b" after=1",desc+b" after=1",listed+b" after=1",lookup+b" after=1"]
        original={"original_child_observation":terminal.decode(),"original_child_alive_observed":True}
        trace={"trace_complete_window":True,"binder_context_manager_ioctls":[{"pid":37,"return":0,"seq":12}],
               "event_loop_calls_tail":[{"pid":37,"seq":20}]}
        def inspect(rows):
            return m.inspect_binder_ping(b"\n".join(rows),trace,original,shell=True,interface=True,list_services=True,lookup=True)
        report=inspect(lines)
        self.assertTrue(report["shell_check_service_verified"])
        self.assertTrue(report["shell_returned_handle_ping_verified"])
        self.assertIsNone(report["shell_lookup_failure_stage"])
        self.assertFalse(report["property_service_ready_verified"])
        for code,stage in ((12,"missing_union_header"),(25,"manager_object_offsets"),(30,"returned_handle_interface"),(31,"returned_handle_ping")):
            failed=list(lines)
            failed[11]=lookup+b" during="+str(code).encode()
            report=inspect(failed)
            self.assertFalse(report["shell_check_service_verified"])
            self.assertEqual(report["shell_lookup_failure_stage"],stage)
        for index,replacement in ((4,b" before=0"),(10,b" during=0"),(11,b" during=3"),(18,b" after=0")):
            bad=list(lines)
            bad[index]=bad[index].split(b":")[0]+b":"+replacement
            self.assertFalse(inspect(bad)["shell_check_service_verified"])
        with self.assertRaises(ValueError):
            inspect(lines[:-1])
        bad=list(lines)
        bad[10],bad[11]=bad[11],bad[10]
        with self.assertRaises(ValueError):
            inspect(bad)

    def test_real_private_diagnostic_disk(self):
        import os
        import shutil
        import tempfile
        from r800_wear51_sm_diagnostic_disk import build,verify_disk
        if not all(shutil.which(x) for x in ("mke2fs","debugfs","e2fsck","dumpe2fs")):
            if os.environ.get("GALWEAR_REQUIRE_EXT4_TEST")=="1":
                self.fail("Required ext4 tools unavailable")
            self.skipTest("Ext4 tools unavailable")
        raw=b"diagnostic fixture"
        labels={"/system/bin":"u:object_r:system_file:s0",
                "/system/bin/servicemanager":"u:object_r:servicemanager_exec:s0"}
        with tempfile.TemporaryDirectory() as tmp:
            image,report=build(Path(tmp)/"diag",raw,m.sha(raw),labels)
            self.assertTrue(report["offline_label_readback_verified"])
            self.assertFalse(report["original_service_manager_included"])
            verify_disk(image,report["image_sha256"])
            shell_image,shell_report=build(Path(tmp)/"diag-shell",raw,m.sha(raw),labels,shell_context="u:object_r:shell_exec:s0")
            self.assertEqual(shell_report["shell_diagnostic_context"],"u:object_r:shell_exec:s0")
            verify_disk(shell_image,shell_report["image_sha256"])
            with self.assertRaises(ValueError):
                verify_disk(image,"0"*64)

    def test_plan_rejects_conflicting_sources(self):
        path="/system/bin/servicemanager"
        report={"platform_labels":{path:"u:object_r:servicemanager_exec:s0"},
                "original_apex_labels":{},"platform_label_count":1,"apex_label_count":0}
        self.assertEqual(len(m.label_plan(report)),1)
        report["original_apex_labels"][path]={"context":"u:object_r:system_file:s0"}
        report["apex_label_count"]=1
        with self.assertRaises(ValueError):
            m.label_plan(report)

if __name__=="__main__":
    unittest.main()
