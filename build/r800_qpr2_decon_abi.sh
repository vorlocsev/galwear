#!/usr/bin/env bash
# Compile-only comparison; do not install or invoke a display ioctl.
set -euo pipefail
[[ $# == 5 ]]
kernel=$(realpath "$1")
out=$(realpath "$2")
scratch=$(realpath -m "$3")
report=$(realpath "$4")
clang=$(realpath "$5")
repo=$(cd "$(dirname "$0")/.." && pwd)
[[ $(git -C "$kernel" rev-parse HEAD) == 5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793 ]]
grep -Fx CONFIG_COMPAT=y "$out/.config"
[[ ! -e "$scratch" ]]
mkdir "$scratch"
dir=drivers/video/fbdev/exynos/dpu30
probe="$dir/galwear_decon_abi.c"
[[ ! -e "$kernel/$probe" ]]
trap 'rm -f -- "$kernel/$probe"' EXIT
cp "$repo/src/abi_probe/decon_ioctl_layout.c" "$kernel/$probe"
make -C "$kernel" ARCH=arm64 O="$out" CC="$clang/clang" LLVM=1 LLVM_IAS=1 \
    CROSS_COMPILE=aarch64-linux-gnu- CROSS_COMPILE_COMPAT=arm-linux-gnueabi- \
    CLANG_TRIPLE=aarch64-linux-gnu- "$dir/galwear_decon_abi.o"
arm-linux-gnueabi-gcc -std=c11 -Wall -Wextra -Werror \
    -I"$repo/src/hal" -c "$repo/src/abi_probe/decon_ioctl_layout.c" -o "$scratch/hwc.o"
readelf -h "$out/$dir/galwear_decon_abi.o" > "$report/r800-decon-kernel-abi-elf.txt"
readelf -h "$scratch/hwc.o" > "$report/r800-decon-hwc-abi-elf.txt"
grep -Eq 'Machine:.*AArch64' "$report/r800-decon-kernel-abi-elf.txt"
grep -Eq 'Machine:[[:space:]]+ARM$' "$report/r800-decon-hwc-abi-elf.txt"
aarch64-linux-gnu-objcopy --dump-section ".galwear_decon_abi=$scratch/kernel.bin" "$out/$dir/galwear_decon_abi.o"
arm-linux-gnueabi-objcopy --dump-section ".galwear_decon_abi=$scratch/hwc.bin" "$scratch/hwc.o"
python3 - "$scratch" "$report" "$kernel/$dir" "$repo/src/hal/r800_decon_abi.h" <<'PY'
import hashlib, json, pathlib, re, struct, sys
scratch, report, driver, header = map(pathlib.Path, sys.argv[1:])
labels = ("ioctl", "ioctl_size", "ioctl_direction", "max_windows",
          "window_size", "window_align", "payload_size", "payload_align",
          "frame_size", "rect_size", "dpp_size", "retire_fence", "fd_odma",
          "config", "state", "fd_idma", "acq_fence", "rel_fence", "plane_alpha",
          "blending", "channel", "format", "dpp_parm", "block_area",
          "transparent_area", "opaque_area", "src", "dst", "protection", "compression",
          "state_disabled", "state_buffer", "format_rgba8888", "blend_none",
          "vsync_ioctl", "power_ioctl", "power_doze", "power_doze_suspend")
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def decode(name):
    data = (scratch/(name+".bin")).read_bytes()
    if len(data) != 4*len(labels):
        raise ValueError("Unexpected table length")
    return dict(zip(labels, struct.unpack("<"+"I"*len(labels), data)))
kernel, hwc = decode("kernel"), decode("hwc")
diff = {k:dict(kernel=kernel[k],hwc=hwc[k]) for k in labels if kernel[k]!=hwc[k]}
source = (driver/"decon_core.c").read_text()
forward = bool(re.search(r"static int decon_compat_ioctl\s*\([^{}]+\)\s*\{\s*arg\s*=\s*\(unsigned long\)\s*compat_ptr\(arg\);\s*return decon_ioctl\(info,\s*cmd,\s*arg\);\s*\}", source))
result = dict(schema=1, compared_fields=len(labels), kernel=kernel, hwc=hwc,
              differences=diff, kernel_header_sha256=digest(driver/"decon.h"),
              hwc_header_sha256=digest(header), compat_forwarding_source_matches=forward,
              selected_layout_matches=not diff, pixel_format_values_verified=kernel["format_rgba8888"]==hwc["format_rgba8888"],
              power_vsync_constants_match=all(kernel[k]==hwc[k] for k in
                ("vsync_ioctl","power_ioctl","power_doze","power_doze_suspend")),
              hwc_service_registration_verified=False, ioctl_executed=False,
              runtime_verified=False, safe_to_flash=False)
(report/"r800-decon-hwc-abi.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result,indent=2))
if diff or not forward:
    raise SystemExit("DECON HWC ABI review required")
PY
