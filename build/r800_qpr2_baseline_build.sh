#!/usr/bin/env bash
# NON-RELEASE: core kernel baseline only. No external modules, packaging or flashing.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "usage: $0 <new-scratch-workspace> <new-report-dir>" >&2
    exit 2
fi
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(realpath -m "$1")
report=$(realpath -m "$2")
for p in "$work" "$report"; do
    [[ "$p" != / && "$p" != "$repo" && "$p" != "$repo/"* && ! -e "$p" ]]
done
[[ "$work" != "$report" && "$report" != "$work/"* && "$work" != "$report/"* ]]
mkdir -p "$work" "$report"
lock="$repo/build/r800-qpr2-workspace-lock.json"
python3 - "$lock" > "$report/projects.tsv" <<'PY'
import json, re, sys
lock = json.load(open(sys.argv[1]))
paths = {
    "kernel/exynos": "private/exynos-google-cw",
    "kernel/exynos-modules/config": "private/exynos-google-cw-extra/config",
    "kernel/exynos-modules/devicetree": "private/exynos-google-cw-extra/devicetree",
    "platform/prebuilts/clang/host/linux-x86": "prebuilts-master/clang/host/linux-x86",
}
assert lock["tag"] == "android-wear-15.0.0_r0.11"
seen = set()
for p in lock["projects"]:
    name = p["project"]
    if name not in paths:
        continue
    assert name not in seen and p["path"] == paths[name]
    assert re.fullmatch(r"[a-f0-9]{40}", p["revision"])
    seen.add(name)
    print(name, p["path"], p["revision"], sep="\t")
assert seen == set(paths)
PY
while IFS=$'\t' read -r project path revision; do
    dest="$work/$path"
    mkdir -p "$dest"
    git -C "$dest" init -q
    git -C "$dest" remote add origin "https://android.googlesource.com/$project"
    timeout 20m git -C "$dest" -c protocol.version=2 fetch --depth=1 --filter=blob:none --no-tags origin refs/tags/android-wear-15.0.0_r0.11
    [[ $(git -C "$dest" rev-parse 'FETCH_HEAD^{commit}') == "$revision" ]]
    if [[ "$project" == platform/prebuilts/clang/host/linux-x86 ]]; then
        git -C "$dest" sparse-checkout set --cone clang-r416183b
    fi
    timeout 20m git -C "$dest" -c advice.detachedHead=false checkout --detach "$revision"
    [[ $(git -C "$dest" rev-parse HEAD) == "$revision" ]]
    printf '%s\t%s\n' "$project" "$revision" >> "$report/checked-out.tsv"
done < "$report/projects.tsv"
kernel="$work/private/exynos-google-cw"
config="$work/private/exynos-google-cw-extra/config"
dts="$work/private/exynos-google-cw-extra/devicetree"
clang="$work/prebuilts-master/clang/host/linux-x86/clang-r416183b/bin"
out="$work/out"
mkdir "$out"
python3 - "$lock" "$work" <<'PY'
import hashlib, json, pathlib, sys
lock = json.load(open(sys.argv[1]))
root = pathlib.Path(sys.argv[2])
for path, expected in lock["source_hashes"].items():
    if path == "build/build.sh":
        continue # official wrapper belongs to later full workspace build
    assert hashlib.sha256((root/path).read_bytes()).hexdigest() == expected, path
PY
# Linkfiles based on public r11 workspace layout. Do not overwrite any tracked file.
ln -s "$config/r11_defconfig" "$kernel/arch/arm64/configs/r11_defconfig"
ln -s "$config/dtboimg.cfg" "$kernel/arch/arm64/boot/dts/dtboimg.cfg"
ln -s "$dts" "$kernel/arch/arm64/boot/dts/exynos/exynos9110"
ln -s "$dts/r11.dts" "$kernel/arch/arm64/boot/dts/exynos/r11.dts"
export PATH="$clang:$PATH"
test -x "$clang/clang"
"$clang/clang" --version | tee "$report/clang-version.txt"
aarch64-linux-gnu-gcc --version > "$report/gcc-version.txt"
arm-linux-gnueabi-gcc --version > "$report/gcc-compat-version.txt"
args=(ARCH=arm64 O="$out" CC="$clang/clang" LLVM=1 LLVM_IAS=1
      CROSS_COMPILE=aarch64-linux-gnu- CROSS_COMPILE_COMPAT=arm-linux-gnueabi-
      CLANG_TRIPLE=aarch64-linux-gnu-)
make -C "$kernel" "${args[@]}" r11_defconfig
cp "$out/.config" "$report/effective.config"
make -C "$kernel" "${args[@]}" -j4 Image
test -s "$out/vmlinux"
test -s "$out/arch/arm64/boot/Image"
# Verify ELF machine and ARM64 raw Image magic, record hashes only.
readelf -h "$out/vmlinux" > "$report/vmlinux-header.txt"
grep -Eq 'Machine:.*AArch64' "$report/vmlinux-header.txt"
python3 - "$out" "$report" <<'PY'
import hashlib, json, pathlib, sys
out, report = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
image = out/"arch/arm64/boot/Image"
with image.open("rb") as f:
    assert f.read(64)[56:60] == b"ARM\x64"
result = dict(schema=1, core_image_compiled=True, vmlinux_aarch64=True,
    image_bytes=image.stat().st_size, image_sha256=digest(image),
    vmlinux_sha256=digest(out/"vmlinux"), config_sha256=digest(out/".config"),
    google_r11_defconfig_used=True, r800_patch_applied=False,
    official_full_build_verified=False, external_modules_built=False,
    dtb_verified=False, hardware_tested=False, safe_to_flash=False)
(report/"baseline-build.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# Separate DTB gate: keep baseline core evidence even if board DTB compilation fails.
make -C "$kernel" "${args[@]}" -j4 exynos/r11.dtb
pixel_dtb="$out/arch/arm64/boot/dts/exynos/r11.dtb"
test -s "$pixel_dtb"
# Historical R800 DTS is compiled independently, without altering any source data.
dtc -I dts -O dtb -o "$out/r800-historical.dtb" "$repo/src/dt/r800.dts" \
    2>"$report/r800-dtc-diagnostics.txt"
python3 "$repo/build/r800_qpr2_dtb_compare.py" "$pixel_dtb" "$out/r800-historical.dtb" > "$report/dtb-comparison.json"
python3 - "$report/dtb-comparison.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
for name in ("pixel_watch", "r800"):
    d = r[name]
    print(name, d["model"], d["node_count"], d["sha256"])
for key in ("common_enabled_compatible", "pixel_only_enabled_compatible", "r800_only_enabled_compatible"):
    print(key, len(r[key]))
print("R800-only enabled compatible strings:", r["r800_only_enabled_compatible"])
assert not r["safe_to_flash"]
PY

# Stock Mali evidence must be collected before modifying kernel sources or config.
python3 "$repo/build/r800_qpr2_mali_audit.py" --kernel "$kernel" --out "$out" \
    --config "$report/effective.config" --comparison "$report/dtb-comparison.json" \
    --pixel-dtb "$pixel_dtb" --r800-dtb "$out/r800-historical.dtb" \
    | tee "$report/r800-mali-audit.json"

# Compare selected stock Mali UAPI binary layouts across both ARM ABIs.
bash "$repo/build/r800_qpr2_mali_abi.sh" "$kernel" "$work/mali-abi" "$report"

# Check legacy HWC ABI against the actual QPR2 kernel build environment.
bash "$repo/build/r800_qpr2_decon_abi.sh" "$kernel" "$out" "$work/decon-abi" "$report" "$clang"

# Separate experimental driver gate. The original Google Image above remains the
# control; never package or publish a kernel with the historical driver.
python3 "$repo/build/r800_qpr2_detent_prepare.py" --kernel "$kernel" \
    --patch "$repo/src/kernel/r800-wearos.patch" --report "$report/r800-detent-source.json"
"$kernel/scripts/config" --file "$out/.config" --enable INPUT_MISC --enable INPUT_TIZEN_DETENT
make -C "$kernel" "${args[@]}" olddefconfig
grep -Fx CONFIG_INPUT_TIZEN_DETENT=y "$out/.config"
make -C "$kernel" "${args[@]}" -j4 drivers/input/misc/tizen_detent.o
obj="$out/drivers/input/misc/tizen_detent.o"
test -s "$obj"
readelf -h "$obj" > "$report/r800-detent-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-detent-elf.txt"
readelf -Ws "$obj" > "$report/r800-detent-symbols.txt"
python3 - "$obj" "$report" "$out/.config" <<'PY'
import hashlib, json, pathlib, sys
obj, report, config = map(pathlib.Path, sys.argv[1:])
symbols = (report/"r800-detent-symbols.txt").read_text().splitlines()
defined = {f[7] for line in symbols if len(f := line.split()) >= 8 and f[6] != "UND"}
required = {"hall_sensor_probe", "hall_sensor_detect_handler"}
assert required <= defined, sorted(required - defined)
result = dict(schema=1, driver="tizen_detent", object_compiled=True,
    object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),
    effective_config_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
    defined_symbols=sorted(required), linked_into_image=False,
    runtime_verified=False, safe_to_flash=False)
(report/"r800-detent-compile.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# Compile the resource-managed replacement separately; retain historical object evidence.
cc -std=c99 -Wall -Wextra -Werror "$repo/tests/qpr2_detent_state_test.c" -o "$work/detent-state-test"
"$work/detent-state-test"
cp "$repo/src/kernel/qpr2/tizen_detent.c" "$kernel/drivers/input/misc/tizen_detent.c"
cp "$repo/src/kernel/qpr2/detent_state.h" "$kernel/drivers/input/misc/detent_state.h"
rm -- "$obj"
make -C "$kernel" "${args[@]}" -j4 drivers/input/misc/tizen_detent.o
test -s "$obj"
readelf -h "$obj" > "$report/r800-detent-managed-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-detent-managed-elf.txt"
readelf -Ws "$obj" > "$report/r800-detent-managed-symbols.txt"
python3 - "$obj" "$report" "$repo/src/kernel/qpr2" <<'PY'
import hashlib, json, pathlib, sys
obj, report, sources = map(pathlib.Path, sys.argv[1:])
symbols = (report/"r800-detent-managed-symbols.txt").read_text().splitlines()
defined = {f[7] for line in symbols if len(f := line.split()) >= 8 and f[6] != "UND"}
required = {"hall_sensor_probe", "hall_sensor_detect_handler", "hall_sensor_remove"}
assert required <= defined, sorted(required - defined)
result = dict(schema=1, driver="tizen_detent_managed", object_compiled=True,
    state_host_tests_passed=True,
    source_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in (sources/"tizen_detent.c", sources/"detent_state.h")},
    object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),
    linked_into_image=False, suspend_wake_enabled=False,
    runtime_verified=False, safe_to_flash=False)
(report/"r800-detent-managed-compile.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# R800 touchscreen: historical source changes, distinct compile-only gate.
python3 "$repo/build/r800_qpr2_touch_prepare.py" --kernel "$kernel" \
    --patch "$repo/src/kernel/r800-wearos.patch" --report "$report/r800-touch-source.json"
"$kernel/scripts/config" --file "$out/.config" --enable INPUT_TOUCHSCREEN --enable TOUCHSCREEN_ZXT_ZTM620
make -C "$kernel" "${args[@]}" olddefconfig
grep -Fx CONFIG_TOUCHSCREEN_ZXT_ZTM620=y "$out/.config"
make -C "$kernel" "${args[@]}" -j4 drivers/input/touchscreen/zxt_ztm620_ts.o
touch_obj="$out/drivers/input/touchscreen/zxt_ztm620_ts.o"
test -s "$touch_obj"
readelf -h "$touch_obj" > "$report/r800-touch-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-touch-elf.txt"
readelf -Ws "$touch_obj" > "$report/r800-touch-symbols.txt"
python3 - "$touch_obj" "$report" "$out/.config" <<'PY'
import hashlib, json, pathlib, sys
obj, report, config = map(pathlib.Path, sys.argv[1:])
symbols = (report/"r800-touch-symbols.txt").read_text().splitlines()
defined = {f[7] for line in symbols if len(f := line.split()) >= 8 and f[6] != "UND"}
required = {"ztm620_probe", "ztm620_touch_work"}
assert required <= defined, sorted(required - defined)
result = dict(schema=1, driver="zxt_ztm620_ts", object_compiled=True,
    object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),
    effective_config_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
    defined_symbols=sorted(required),
    firmware_upgrade_entry_blocked=True, firmware_safety_verified=False,
    linked_into_image=False, runtime_verified=False, safe_to_flash=False)
(report/"r800-touch-compile.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# Isolated AMOLED panel compile gate: no shared DSIM/DECON patches, no new Image.
python3 "$repo/build/r800_qpr2_panel_prepare.py" --kernel "$kernel" \
    --patch "$repo/src/kernel/r800-wearos.patch" --report "$report/r800-panel-source.json"
"$kernel/scripts/config" --file "$out/.config" --enable FB --enable EXYNOS_DPU30 \
    --enable EXYNOS_MIPI_DSIM --enable EXYNOS_COMMON_PANEL
make -C "$kernel" "${args[@]}" olddefconfig
for symbol in FB EXYNOS_DPU30 EXYNOS_MIPI_DSIM EXYNOS_COMMON_PANEL; do
    grep -Fx "CONFIG_$symbol=y" "$out/.config"
done
panel_path=drivers/video/fbdev/exynos/dpu30/panels/panel-samsung-s6e36w3x01.o
make -C "$kernel" "${args[@]}" -j4 "$panel_path"
panel_obj="$out/$panel_path"
test -s "$panel_obj"
readelf -h "$panel_obj" > "$report/r800-panel-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-panel-elf.txt"
readelf -Ws "$panel_obj" > "$report/r800-panel-symbols.txt"
readelf -Ws "$out/vmlinux" > "$work/qpr2-baseline-vmlinux-symbols.txt"
python3 - "$panel_obj" "$report" "$out/.config" "$work/qpr2-baseline-vmlinux-symbols.txt" <<'PY'
import hashlib, json, pathlib, sys
obj, report, config, baseline_symbols = map(pathlib.Path, sys.argv[1:])
def entries(path):
    return [f for line in path.read_text().splitlines()
            if len(f := line.split()) >= 8 and f[0].endswith(":")]
symbols = entries(report/"r800-panel-symbols.txt")
defined = {f[7] for f in symbols if f[6] != "UND"}
undefined = {f[7] for f in symbols if f[6] == "UND"}
assert "panel_s6e36w3x01_ops" in defined
baseline = {f[7] for f in entries(baseline_symbols) if f[6] != "UND"}
result = dict(schema=1, panel="S6E36W3X01", object_compiled=True,
    object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),
    effective_config_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
    undefined_symbols=sorted(undefined), absent_from_baseline_vmlinux=sorted(undefined-baseline),
    baseline_symbol_presence_only=True, panel_registered_in_dispatcher=False,
    linked_into_image=False, panel_power_sequence_verified=False,
    runtime_verified=False, safe_to_flash=False)
(report/"r800-panel-compile.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# Panel-only link experiment. Restore tracked input code and original config
# after retaining all input object evidence, to avoid conflating link failures.
git -C "$kernel" restore --source=HEAD -- \
    drivers/input/misc/Kconfig drivers/input/misc/Makefile \
    drivers/input/touchscreen/Makefile drivers/input/touchscreen/zxt_ztm620_ts.c
cp "$report/effective.config" "$out/.config"
make -C "$kernel" "${args[@]}" olddefconfig
for symbol in FB EXYNOS_DPU30 EXYNOS_MIPI_DSIM EXYNOS_COMMON_PANEL; do
    grep -Fx "CONFIG_$symbol=y" "$out/.config"
done
python3 "$repo/build/r800_qpr2_panel_link.py" --kernel "$kernel" \
    --source-report "$report/r800-panel-source.json" --report "$report/r800-panel-registration.json"
make -C "$kernel" "${args[@]}" -j4 Image
readelf -h "$out/vmlinux" > "$report/r800-panel-linked-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-panel-linked-elf.txt"
readelf -Ws "$out/vmlinux" > "$work/qpr2-panel-linked-symbols.txt"
python3 - "$out" "$report" "$work/qpr2-panel-linked-symbols.txt" <<'PY'
import hashlib, json, pathlib, sys
out, report, sym = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
symbols = {f[7] for line in sym.read_text().splitlines()
           if len(f := line.split()) >= 8 and f[0].endswith(":") and f[6] != "UND"}
required = {"panel_s6e36w3x01_ops", "dsim_read_data", "dsim_write_data"}
assert required <= symbols, sorted(required-symbols)
image = out/"arch/arm64/boot/Image"
with image.open("rb") as f:
    assert f.read(64)[56:60] == b"ARM\x64"
result = dict(schema=1, experiment="panel_only", defined_symbols=sorted(required),
    panel_linked_into_image=True, panel_registration_source_prepared=True,
    image_bytes=image.stat().st_size, image_sha256=digest(image),
    vmlinux_sha256=digest(out/"vmlinux"), config_sha256=digest(out/".config"),
    r800_input_port_enabled=False, shared_dsim_decon_patches_applied=False,
    panel_power_sequence_verified=False, runtime_verified=False, safe_to_flash=False)
(report/"r800-panel-link.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# Fence-only delta on top of the panel link experiment. No hardware run.
python3 "$repo/build/r800_qpr2_fence_prepare.py" --kernel "$kernel" \
    --patch "$repo/src/kernel/r800-wearos.patch" --report "$report/r800-fence-source.json"
grep -Fx CONFIG_SYNC_FILE=y "$out/.config"
make -C "$kernel" "${args[@]}" -j4 Image
readelf -h "$out/vmlinux" > "$report/r800-fence-linked-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-fence-linked-elf.txt"
readelf -Ws "$out/vmlinux" > "$work/qpr2-fence-linked-symbols.txt"
python3 - "$out" "$report" "$work/qpr2-fence-linked-symbols.txt" <<'PY'
import hashlib, json, pathlib, sys
out, report, sym = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
symbols = {f[7] for line in sym.read_text().splitlines()
           if len(f := line.split()) >= 8 and f[0].endswith(":") and f[6] != "UND"}
required = {"decon_reserve_release_fences", "decon_install_release_fences",
            "decon_cancel_release_fences", "panel_s6e36w3x01_ops"}
assert required <= symbols, sorted(required-symbols)
assert "decon_create_release_fences" not in symbols
image = out/"arch/arm64/boot/Image"
with image.open("rb") as f:
    assert f.read(64)[56:60] == b"ARM\x64"
result = dict(schema=1, experiment="panel_plus_fence", defined_symbols=sorted(required),
    legacy_release_fence_function_absent=True, fence_changes_linked_into_image=True,
    image_bytes=image.stat().st_size, image_sha256=digest(image),
    vmlinux_sha256=digest(out/"vmlinux"), config_sha256=digest(out/".config"),
    display_power_changes_applied=False, fd_fault_injection_tested=False,
    surfaceflinger_tested=False, runtime_verified=False, safe_to_flash=False)
(report/"r800-fence-link.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# DSIM transport delta, retaining the panel/fence link report separately.
python3 "$repo/build/r800_qpr2_dsim_prepare.py" --kernel "$kernel" \
    --patch "$repo/src/kernel/r800-wearos.patch" --report "$report/r800-dsim-source.json"
make -C "$kernel" "${args[@]}" -j4 Image
readelf -h "$out/vmlinux" > "$report/r800-dsim-linked-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-dsim-linked-elf.txt"
readelf -Ws "$out/vmlinux" > "$work/qpr2-dsim-linked-symbols.txt"
python3 - "$out" "$report" "$work/qpr2-dsim-linked-symbols.txt" <<'PY'
import hashlib, json, pathlib, sys
out, report, sym = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
symbols = {f[7] for line in sym.read_text().splitlines()
           if len(f := line.split()) >= 8 and f[0].endswith(":") and f[6] != "UND"}
required = {"dsim_read_data", "dsim_write_data", "panel_s6e36w3x01_ops",
            "decon_reserve_release_fences", "decon_install_release_fences",
            "decon_cancel_release_fences"}
assert required <= symbols, sorted(required-symbols)
assert "r800_dsim_te_gate" not in symbols
image = out/"arch/arm64/boot/Image"
with image.open("rb") as f:
    assert f.read(64)[56:60] == b"ARM\x64"
result = dict(schema=1, experiment="panel_fence_dsim_transport",
    defined_symbols=sorted(required), dsim_transport_changes_linked=True,
    image_bytes=image.stat().st_size, image_sha256=digest(image),
    vmlinux_sha256=digest(out/"vmlinux"), config_sha256=digest(out/".config"),
    power_timing_changes_applied=False, dsim_fault_injection_tested=False,
    panel_commands_tested=False, runtime_verified=False, safe_to_flash=False)
(report/"r800-dsim-link.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# Opt-in R800 link timing profile, without TE or power sequencing changes.
python3 "$repo/build/r800_qpr2_dsim_timing_prepare.py" --kernel "$kernel" \
    --report "$report/r800-dsim-timing-source.json"
make -C "$kernel" "${args[@]}" -j4 Image
readelf -h "$out/vmlinux" > "$report/r800-dsim-timing-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-dsim-timing-elf.txt"
readelf -Ws "$out/vmlinux" > "$work/qpr2-dsim-timing-symbols.txt"
python3 - "$out" "$report" "$work/qpr2-dsim-timing-symbols.txt" <<'PY'
import hashlib, json, pathlib, sys
out, report, sym = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
symbols = {f[7] for line in sym.read_text().splitlines()
           if len(f := line.split()) >= 8 and f[0].endswith(":") and f[6] != "UND"}
required = {"r800_dsim_timing", "dsim_read_data", "dsim_write_data",
            "panel_s6e36w3x01_ops", "decon_reserve_release_fences"}
assert required <= symbols, sorted(required-symbols)
assert "r800_dsim_te_gate" not in symbols
image = out/"arch/arm64/boot/Image"
with image.open("rb") as f:
    assert f.read(64)[56:60] == b"ARM\x64"
result = dict(schema=1, experiment="panel_fence_dsim_opt_in_timing",
    defined_symbols=sorted(required), timing_profile_linked=True,
    image_bytes=image.stat().st_size, image_sha256=digest(image),
    vmlinux_sha256=digest(out/"vmlinux"), config_sha256=digest(out/".config"),
    enabled_by_default=False, te_override_applied=False,
    power_sequence_changes_applied=False, runtime_verified=False, safe_to_flash=False)
(report/"r800-dsim-timing-link.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# TE initialization experiment: exact board profile, off by default.
python3 "$repo/build/r800_qpr2_te_prepare.py" --kernel "$kernel" \
    --transport-report "$report/r800-dsim-source.json" --report "$report/r800-te-source.json"
make -C "$kernel" "${args[@]}" -j4 Image
readelf -h "$out/vmlinux" > "$report/r800-te-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-te-elf.txt"
readelf -Ws "$out/vmlinux" > "$work/qpr2-te-symbols.txt"
python3 - "$out" "$report" "$work/qpr2-te-symbols.txt" <<'PY'
import hashlib, json, pathlib, sys
out, report, sym = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
symbols = {f[7] for line in sym.read_text().splitlines()
           if len(f := line.split()) >= 8 and f[0].endswith(":") and f[6] != "UND"}
required = {"r800_te_init", "r800_dsim_timing", "dsim_read_data", "dsim_write_data",
            "panel_s6e36w3x01_ops", "decon_reserve_release_fences"}
assert required <= symbols, sorted(required-symbols)
image = out/"arch/arm64/boot/Image"
with image.open("rb") as f:
    assert f.read(64)[56:60] == b"ARM\x64"
result = dict(schema=1, experiment="panel_fence_dsim_timing_te",
    defined_symbols=sorted(required), te_experiment_linked=True,
    image_bytes=image.stat().st_size, image_sha256=digest(image),
    vmlinux_sha256=digest(out/"vmlinux"), config_sha256=digest(out/".config"),
    enabled_by_default=False, power_sequence_changes_applied=False,
    concurrency_verified=False, hardware_te_tested=False,
    runtime_verified=False, safe_to_flash=False)
(report/"r800-te-link.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY

# R800 power contract: audit the compiled historical DTB and link guards.
# Missing bindings are evidence of a blocker, not permission to power the panel.
python3 "$repo/build/r800_qpr2_panel_power_dt.py" "$out/r800-historical.dtb" \
    | tee "$report/r800-panel-power-dt.json"
python3 "$repo/build/r800_qpr2_panel_power_candidates.py" "$out/r800-historical.dtb" \
    | tee "$report/r800-panel-power-candidates.json"
# Scratch-only disabled candidate: never exported as a boot artifact.
python3 "$repo/build/r800_qpr2_panel_candidate_dtb.py" "$out/r800-historical.dtb" \
    "$work/r800-panel-disabled-candidate.dtb" | tee "$report/r800-panel-disabled-candidate.json"
python3 "$repo/build/r800_qpr2_panel_power_prepare.py" --kernel "$kernel" \
    --registration-report "$report/r800-panel-registration.json" --report "$report/r800-panel-power-source.json"
make -C "$kernel" "${args[@]}" -j4 Image
readelf -h "$out/vmlinux" > "$report/r800-panel-power-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-panel-power-elf.txt"
readelf -Ws "$out/vmlinux" > "$work/qpr2-panel-power-symbols.txt"
python3 - "$out" "$report" "$work/qpr2-panel-power-symbols.txt" <<'PY'
import hashlib, json, pathlib, sys
out, report, sym = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
symbols = {f[7] for line in sym.read_text().splitlines()
           if len(f := line.split()) >= 8 and f[0].endswith(":") and f[6] != "UND"}
required = {"panel_s6e36w3x01_ops", "check_mux_state", "r800_te_init", "r800_dsim_timing"}
assert required <= symbols, sorted(required-symbols)
image = out/"arch/arm64/boot/Image"
with image.open("rb") as f:
    assert f.read(64)[56:60] == b"ARM\x64"
dt = json.loads((report/"r800-panel-power-dt.json").read_text())
result = dict(schema=1, experiment="panel_power_binding_guards",
    defined_symbols=sorted(required), power_guard_build_completed=True,
    image_bytes=image.stat().st_size, image_sha256=digest(image),
    vmlinux_sha256=digest(out/"vmlinux"), config_sha256=digest(out/".config"),
    missing_required_properties=dt["missing_required_properties"],
    reset_gpio_verified=False, regulator_mapping_verified=False,
    power_sequence_verified=False, runtime_verified=False, safe_to_flash=False)
(report/"r800-panel-power-link.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
PY
