#!/usr/bin/env bash
set -eo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="$(realpath "${1:?AOSP workspace required}")"
target="${2:?explicit AOSP lunch target required}"
[[ "${3:-}" == --confirm-build ]] || exit 2
[[ "$target" =~ ^[A-Za-z0-9_]+-[A-Za-z0-9_]+-[A-Za-z0-9_]+$ ]]
jobs="${AOSP_BUILD_JOBS:-4}"
[[ "$jobs" =~ ^([1-9]|1[0-6])$ ]]
bash "$root/build/aosp15-soong-preflight.sh" "$workspace"
test -f "$workspace/.repo/galwear-manifest.lock.xml"
for f in Android.bp binder_echo.cpp; do
    cmp "$root/src/abi_probe/$f" "$workspace/external/galwear_abi_probe/$f"
done
cd "$workspace"
export OUT_DIR=out/galwear-probe
test ! -e "$OUT_DIR"
source build/envsetup.sh
lunch "$target"
[[ "$(get_build_var TARGET_ARCH)" == arm64 ]]
[[ "$(get_build_var TARGET_2ND_ARCH)" == arm ]]
m -j"$jobs" galwear_binder_echo
printf 'soong_module_build_passed=true\nelf_verification_performed=false\nruntime_tested=false\nsafe_to_flash=false\n'
