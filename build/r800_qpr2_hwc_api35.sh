#!/usr/bin/env bash
# Compile/link only: no installed HAL, donor blobs, or runtime claim.
set -euo pipefail
[[ $# == 3 ]]
repo=$(realpath "$1")
ndk=$(realpath "$2")
out=$(realpath -m "$3")
[[ ! -e "$out" ]]
grep -Eq '^Pkg.Revision[[:space:]]*=[[:space:]]*27\.2\.12479018[[:space:]]*$' "$ndk/source.properties"
tool="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
mkdir "$out"
cc="$tool/armv7a-linux-androideabi35-clang"
"$cc" --version
"$cc" -std=gnu11 -O2 -fPIC -mfpu=neon \
    -Werror=implicit-function-declaration -Werror=incompatible-pointer-types \
    -I"$repo/src/hal/include" -c "$repo/src/hal/hwcomposer_r800.c" -o "$out/hwc.o"
"$cc" -shared -Wl,--no-undefined -Wl,-soname,hwcomposer.r800.so \
    "$out/hwc.o" -llog -ldl -lm -o "$out/hwcomposer.r800.so"
"$tool/llvm-readelf" -h "$out/hwcomposer.r800.so" > "$out/elf.txt"
"$tool/llvm-readelf" --dyn-syms --wide "$out/hwcomposer.r800.so" > "$out/symbols.txt"
"$tool/llvm-readelf" -d "$out/hwcomposer.r800.so" > "$out/dynamic.txt"
python3 - "$repo" "$out" <<'PY'
import hashlib, json, pathlib, re, subprocess, sys
repo, out = map(pathlib.Path,sys.argv[1:])
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
elf = (out/"elf.txt").read_text()
assert re.search(r"Class:\s+ELF32",elf)
assert re.search(r"Machine:\s+ARM\b",elf)
assert re.search(r"Type:\s+DYN",elf)
symbols = (out/"symbols.txt").read_text()
assert re.search(r"\sOBJECT\s+GLOBAL\s+DEFAULT\s+\d+\s+HMI$",symbols,re.M)
dynamic = (out/"dynamic.txt").read_text()
needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
assert needed and set(needed) <= {"libc.so","libm.so","libdl.so","liblog.so"}
assert re.findall(r"\(SONAME\).*?\[([^\]]+)\]",dynamic) == ["hwcomposer.r800.so"]
assert not re.search(r"\((?:RPATH|RUNPATH|TEXTREL)\)",dynamic)
result = dict(schema=1, api=35, ndk="27.2.12479018", abi="armeabi-v7a",
              commit=subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True).strip(),
              source_sha256=digest(repo/"src/hal/hwcomposer_r800.c"),
              decon_header_sha256=digest(repo/"src/hal/r800_decon_abi.h"),
              library_sha256=digest(out/"hwcomposer.r800.so"),
              needed=needed, hmi_exported=True, linked_no_undefined=True,
              uses_repository_legacy_hal_headers=True, platform_soong_verified=False,
              hwc_service_registered=False, runtime_verified=False, safe_to_flash=False)
(out/"hwc-api35.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result,indent=2))
PY
