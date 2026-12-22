#!/usr/bin/env bash
set -euo pipefail
out="${RUNNER_TEMP:?runner scratch required}"
adb_cmd=(adb -s emulator-5554)
prop() { "${adb_cmd[@]}" shell getprop "$1" | tr -d '\r'; }
[[ "$(prop ro.kernel.qemu)" == 1 || "$(prop ro.boot.qemu)" == 1 ]]
[[ "$(prop ro.build.version.sdk)" == 35 ]]
[[ "$(prop ro.product.cpu.abi)" == x86_64 ]]
[[ "$(prop sys.boot_completed)" == 1 ]]
{
    printf 'fingerprint=%s\n' "$(prop ro.build.fingerprint)"
    printf 'abi_list=%s\n' "$(prop ro.product.cpu.abilist)"
    printf 'native_bridge=%s\n' "$(prop ro.dalvik.vm.native.bridge)"
    "${adb_cmd[@]}" shell uname -a
    "${adb_cmd[@]}" shell getenforce
} | tee "$out/arm64-translation-environment.txt"
remote=/data/local/tmp/galwear-arm64-ping
"${adb_cmd[@]}" push "$out/arm64-ping" "$remote"
"${adb_cmd[@]}" shell chmod 700 "$remote"
rc=0
timeout 30s "${adb_cmd[@]}" shell "$remote" > "$out/arm64-translation.stdout" 2> "$out/arm64-translation.stderr" || rc=$?
printf '%s\n' "$rc" > "$out/arm64-translation.exit"
cat "$out/arm64-translation.stdout" "$out/arm64-translation.stderr"
python3 - "$out" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
rc = int((p / "arm64-translation.exit").read_text())
try:
    result = json.loads((p / "arm64-translation.stdout").read_text())
except (ValueError, UnicodeError):
    result = None
passed = (rc == 0 and isinstance(result, dict)
          and result.get("remote_ping_passed") is True
          and result.get("ping_status") == 0)
report = dict(execution_exit=rc, translated_arm64_ping_passed=passed,
              native_arm64_kernel_tested=False, r800_runtime_tested=False,
              safe_to_flash=False, result=result)
(p / "arm64-translation-report.json").write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
raise SystemExit(0 if passed else 1)
PY
