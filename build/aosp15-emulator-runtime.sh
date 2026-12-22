#!/usr/bin/env bash
set -euo pipefail
out="${RUNNER_TEMP:?runner scratch required}"
serial=emulator-5554
adb_cmd=(adb -s "$serial")
prop() { "${adb_cmd[@]}" shell getprop "$1" | tr -d '\r'; }
[[ "$(prop ro.kernel.qemu)" == 1 || "$(prop ro.boot.qemu)" == 1 ]]
[[ "$(prop ro.build.version.sdk)" == 35 ]]
[[ "$(prop ro.product.cpu.abi)" == x86_64 ]]
[[ "$(prop sys.boot_completed)" == 1 ]]
{
    prop ro.build.fingerprint
    "${adb_cmd[@]}" shell uname -a
    "${adb_cmd[@]}" shell getenforce
} > "$out/runtime-fingerprint.txt"
for probe in kernel_ipc_probe binder_probe binder_service_ping; do
    remote="/data/local/tmp/galwear-$probe"
    "${adb_cmd[@]}" push "$out/$probe" "$remote"
    "${adb_cmd[@]}" shell chmod 700 "$remote"
    rc=0
    timeout 20s "${adb_cmd[@]}" shell "$remote" > "$out/$probe.json" || rc=$?
    printf '%s\n' "$rc" > "$out/$probe.exit"
    cat "$out/$probe.json"
done
python3 - "$out" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
b = json.loads((p / "binder_probe.json").read_text())
assert b["pointer_bits"] == 64
n = next(n for n in b["nodes"] if n["path"] == "/dev/binder")
assert n["matches"] and n["empty_exchange_passed"], n
assert (p / "binder_probe.exit").read_text().strip() in ("0", "1")
assert (p / "kernel_ipc_probe.exit").read_text().strip() == "0"
ping = json.loads((p / "binder_service_ping.json").read_text())
assert ping["lookup_available"] and ping["service_found"] and ping["remote"], ping
assert ping["remote_ping_passed"] and ping["ping_status"] == 0, ping
assert (p / "binder_service_ping.exit").read_text().strip() == "0"
print("reference_runtime_baseline_passed=true; remote_binder_ping_passed=true; r800_runtime_tested=false")
PY
