#!/usr/bin/env bash
# Compile-only UAPI layout comparison, no GPU access.
set -euo pipefail
[[ $# == 3 ]]
kernel=$(realpath "$1")
scratch=$(realpath -m "$2")
report=$(realpath "$3")
repo=$(cd "$(dirname "$0")/.." && pwd)
[[ $(git -C "$kernel" rev-parse HEAD) == 5e0f4b78db1043d1eff0a4f45ae8912fe9c4e793 ]]
[[ ! -e "$scratch" ]]
mkdir "$scratch"
header="$kernel/drivers/gpu/arm/t72x/r29p0"
test -f "$header/mali_kbase_ioctl.h"
for arch in arm64 arm; do
    if [[ "$arch" == arm64 ]]; then
        cross=aarch64-linux-gnu
        machine=AArch64
    else
        cross=arm-linux-gnueabi
        machine=ARM
    fi
    # Export target-specific Linux UAPI headers, then compile only.
    make -s -C "$kernel" O="$scratch/headers-$arch-build" ARCH="$arch" \
        CROSS_COMPILE="$cross-" INSTALL_HDR_PATH="$scratch/headers-$arch" headers_install
    "$cross-gcc" -std=c11 -Wall -Wextra -Werror -ffreestanding \
        -I"$scratch/headers-$arch/include" -I"$header" \
        -c "$repo/src/abi_probe/mali_ioctl_layout.c" -o "$scratch/$arch.o"
    readelf -h "$scratch/$arch.o" > "$report/r800-mali-abi-$arch-elf.txt"
    grep -Eq "Machine:[[:space:]]+$machine$" "$report/r800-mali-abi-$arch-elf.txt"
    "$cross-objcopy" --dump-section ".galwear_mali_abi=$scratch/$arch.bin" "$scratch/$arch.o"
done
python3 - "$scratch" "$report" "$header/mali_kbase_ioctl.h" <<'PY'
import hashlib, json, pathlib, struct, sys
scratch, report, header = map(pathlib.Path, sys.argv[1:])
def digest(data):
    return hashlib.sha256(data).hexdigest()
labels = ["version.major", "version.minor"]
for command in ("VERSION_CHECK", "SET_FLAGS", "GET_GPUPROPS", "GET_DDK_VERSION",
                "MEM_ALLOC", "MEM_FREE", "MEM_QUERY", "MEM_SYNC", "JOB_SUBMIT"):
    labels.extend(command+"."+field for field in ("number","size","direction"))
for name in ("version_check", "get_gpuprops", "get_ddk_version", "mem_alloc",
             "mem_query", "mem_free", "mem_sync", "job_submit"):
    labels.extend(name+"."+field for field in ("size","alignment","offset"))
a, b = [(scratch/(arch+".bin")).read_bytes() for arch in ("arm64","arm")]
assert len(a) == len(b) == len(labels)*4
va, vb = [struct.unpack("<"+"I"*len(labels), data) for data in (a,b)]
diff = {k:dict(arm64=x,arm32=y) for k,x,y in zip(labels,va,vb) if x!=y}
result = dict(schema=1, header_sha256=digest(header.read_bytes()),
              arm64=dict(sha256=digest(a),values=dict(zip(labels,va))),
              arm32=dict(sha256=digest(b),values=dict(zip(labels,vb))),
              compared_fields=len(labels), differences=diff,
              selected_kernel_uapi_layout_matches=not diff,
              factory_userspace_abi_verified=False, gpu_accessed=False,
              runtime_verified=False, safe_to_flash=False)
(report/"r800-mali-abi-layout.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result,indent=2))
if diff:
    raise SystemExit("Selected Mali ABI values differ")
PY
