#!/usr/bin/env bash
set -euo pipefail
out="${1:?output directory required}"
mkdir -p "$out"
sha="$(python3 -c 'import json; print(json.load(open("build/aosp15-priority-lock.json"))["projects"]["platform/frameworks/native"])')"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]]
base="https://android.googlesource.com/platform/frameworks/native/+/$sha/libs/binder/ndk"
for path in include_platform/android/binder_manager.h include_platform/android/binder_process.h include_ndk/android/binder_ibinder.h Android.bp; do
  name="${path##*/}"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60 --max-filesize 2097152 "$base/$path?format=TEXT" | base64 --decode > "$out/$name"
  test -s "$out/$name"
done
grep -n 'AServiceManager_addService' "$out/binder_manager.h"
grep -n 'ABinderProcess_joinThreadPool' "$out/binder_process.h"
grep -n 'AIBinder_Class_define' "$out/binder_ibinder.h"
grep -n 'name: "libbinder_ndk"' "$out/Android.bp"
(cd "$out" && sha256sum binder_manager.h binder_process.h binder_ibinder.h Android.bp > SHA256SUMS)
printf 'source_commit=%s\nheader_symbols_present=true\nsoong_build_verified=false\n' "$sha"
