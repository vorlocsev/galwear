#!/usr/bin/env bash
# Download a signed-repository QEMU comparator, without installing it or changing host binfmt.
set -euo pipefail
root=$(realpath "$1")
test -d "$root"
work="$root/qemu-noble"
mkdir "$work"
mkdir -p "$work/lists/partial" "$work/cache/archives/partial" "$work/download" "$work/extracted"
key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
test -r "$key"
opts=(-o "Dir::Etc::sourcelist=$work/sources.list" -o Dir::Etc::sourceparts=- -o "Dir::State::lists=$work/lists" -o "Dir::Cache=$work/cache" -o Acquire::Retries=2 -o Acquire::Languages=none -o APT::Get::List-Cleanup=0 -o Acquire::https::Timeout=30 -o APT::Update::Error-Mode=any)
# Retry complete signed index and exact-version acquisition on official mirrors.
# Never drop the security suite or accept partially updated indexes.
ready=0
for security in https://security.ubuntu.com/ubuntu https://archive.ubuntu.com/ubuntu; do
  rm -rf -- "$work/lists" "$work/download" "$work/cache"
  mkdir -p "$work/lists/partial" "$work/cache/archives/partial" "$work/download"
  printf 'deb [arch=amd64 signed-by=%s] https://archive.ubuntu.com/ubuntu noble universe\ndeb [arch=amd64 signed-by=%s] https://archive.ubuntu.com/ubuntu noble-updates universe\ndeb [arch=amd64 signed-by=%s] %s noble-security universe\n' "$key" "$key" "$key" "$security" > "$work/sources.list"
  echo "WEAR51_QEMU_REPOSITORY_ATTEMPT $security"
  if ! timeout -k 5s 240s apt-get "${opts[@]}" update; then
    echo "Signed index acquisition failed; no stale metadata accepted" >&2
    continue
  fi
  version=$(apt-cache "${opts[@]}" policy qemu-user-static | awk '/Candidate:/ {print $2; exit}')
  if [[ ! "$version" =~ ^1:8\.2\.2\+ds-0ubuntu1(\.[0-9]+)?$ ]]; then
    echo "Expected signed QEMU 8.2.2 candidate unavailable" >&2
    continue
  fi
  if (cd "$work/download" && timeout -k 5s 240s apt-get "${opts[@]}" download "qemu-user-static=$version"); then
    ready=1
    break
  fi
done
if [[ "$ready" != 1 ]]; then
  echo "WEAR51_QEMU_SIGNED_REPOSITORIES_UNAVAILABLE" >&2
  exit 1
fi
mapfile -t packages < <(find "$work/download" -maxdepth 1 -type f -name 'qemu-user-static_*.deb')
test "${#packages[@]}" -eq 1
package="${packages[0]}"
test "$(dpkg-deb -f "$package" Package)" = qemu-user-static
test "$(dpkg-deb -f "$package" Version)" = "$version"
test "$(dpkg-deb -f "$package" Architecture)" = amd64
pin=$(apt-cache "${opts[@]}" show "qemu-user-static=$version" | awk '/^SHA256:/ {print $2; exit}')
[[ "$pin" =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$pin" "$package" | sha256sum -c -
dpkg-deb -x "$package" "$work/extracted"
qemu="$work/extracted/usr/bin/qemu-arm-static"
test -f "$qemu" && test ! -L "$qemu" && test -x "$qemu"
readelf -h "$qemu" | grep -q 'Advanced Micro Devices X86-64'
if readelf -W -l "$qemu" | grep -q INTERP; then
  echo 'Comparator has dynamic interpreter' >&2
  exit 1
fi
mkdir "$work/guest"
mkdir "$work/guest/dev" "$work/guest/proc" "$work/guest/tmp"
touch "$work/guest/qemu"
timeout -k 5s 20s bwrap --unshare-all --die-with-parent --new-session --clearenv \
  --ro-bind "$work/guest" / --ro-bind "$qemu" /qemu --dev /dev --proc /proc \
  --tmpfs /tmp --chdir / /qemu --version | tee "$work/version.txt"
grep -q '^qemu-arm version 8\.2\.2' "$work/version.txt"
python3 - "$work" "$package" "$version" "$pin" "$qemu" "$security" <<'PY'
import hashlib,json,sys
from pathlib import Path
work,package,version,pin,qemu,security=sys.argv[1:]
raw=Path(qemu).read_bytes()
result={"repository":"Ubuntu noble signed APT metadata","security_suite_url":security,
        "all_three_signed_suites_required":True,"package_version":version,
        "package_sha256":pin,"qemu_sha256":hashlib.sha256(raw).hexdigest(),
        "qemu_bytes":len(raw),"qemu_version":(Path(work)/"version.txt").read_text().splitlines()[0],
        "host_install_performed":False,"safe_to_flash":False}
(Path(work)/"comparator.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
print("WEAR51_QEMU_COMPARATOR",json.dumps(result,sort_keys=True))
PY
