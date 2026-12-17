# Android 15 host init verifier build review

Status: SOURCE REVIEW COMPLETE — BUILD NOT ATTEMPTED — NON-RELEASE.

Target baseline: AOSP `platform/system/core`, tag `android-15.0.0_r22`.

## Verified upstream implementation

The pinned `init/Android.bp` defines `host_init_verifier` as a host binary. It compiles the upstream init common sources directly, plus:

- `check_builtins.cpp`
- `host_import_parser.cpp`
- `host_init_verifier.cpp`
- `interface_utils.cpp`

It also requires generated headers `generated_android_ids` and `generated_stub_builtin_function_map`, and host libraries `libbase`, `libselinux`, `libpropertyinfoserializer`, `libpropertyinfoparser`, `libcutils`, `liblog`, `libprocessgroup`, `libprotobuf-cpp-lite`, `libhidl-gen-utils`, and `libhidlmetadata`, plus `libcap`. The upstream build target is therefore a Soong target in an Android source-tree context, not a standalone CMake or one-file compile.

Pinned source blob identities reviewed:

- `init/Android.bp`: tag `android-15.0.0_r22` (see upstream Gitiles tag URL).
- `init/host_init_verifier.cpp`: blob `287857a5cd5a6729440f3b52fc9077e4e62cb3b1`.
- `init/host_import_parser.h`: blob `d6f7286b0a083fd3b3d8d1809c84dd5db2d4c56b`.
- `init/host_builtin_map.py`: blob `41c86ac8a2630d7aab87586b76508e99de2f507c`.

## Execution boundary

The upstream verifier constructs a `Parser`, registers `ServiceParser`, `ActionParser`, and `HostImportParser`, and parses either one RC file or partition `etc/init` directories. After parsing it calls `ActionManager::CheckAllCommands()` and `ServiceList::CheckAllCommands()`. Those are static validation paths; the verifier does not enqueue boot/property events, call `ExecuteOneCommand`, or start services.

The verifier uses process-wide `ActionManager::GetInstance()` and `ServiceList::GetInstance()`. Its current CLI reports validation success/failure, but does not emit a machine-readable inventory of registered services. To prove `apexd-bootstrap` registration, the host target needs a small diagnostic extension at the pinned upstream source revision (or an upstream-linked test executable) that inspects the populated `ServiceList` after parsing. Do not infer registration from a successful verifier exit code.

The verifier's multi-partition mode walks `system`, `system_ext`, `odm`, `vendor`, and `product` in that exact order, parsing each supplied `etc/init` directory. It does not by itself establish the full primary `/system/etc/init/hw/init.rc` boot-script import closure. The harness must explicitly parse the primary RC and record the complete resolved imports, then parse the relevant init directories in the factory's actual load order without silently omitting unavailable partitions.

## Build decision

The existing GalWear Factory Intake runner is `ubuntu-22.04` and installs QEMU, filesystem, SELinux, and compression tools. It does not initialize an AOSP source tree or provide Soong's generated build graph. No upstream Android build was attempted in this review.

Do not attempt to compile a hand-selected subset of C++ files with host system libraries: that would risk ABI/API drift and omit generated Android dependencies. Do not treat a prebuilt verifier from another Android tag as equivalent.

Next implementation gate:

1. Establish a reproducible Android 15 r22 Soong build environment on a dedicated host job or pinned build container.
2. Build the upstream `host_init_verifier` target unchanged first and retain its binary/source provenance.
3. Add a minimal, reviewable diagnostic extension against the same pinned source tree to emit the post-parse service inventory and parse/import diagnostics.
4. Feed it a hash-verified, read-only factory RC fixture with original path layout and only factory-proven property values.
5. Add negative controls for malformed service, missing import, duplicate service, unresolved property import, and assert zero action execution and zero service starts.
6. Only then run the test in CI and publish JSON evidence.

## Safety assertions

- Host-only execution; no physical SM-R800 access.
- No guest image mount/write or repack.
- No event queueing, action execution, service start, `apexd-bootstrap`, or `perform_apex_config`.
- SELinux remains enforcing in all separate experiments.
- `safe_to_flash=false` remains mandatory.

This review does not establish parser registration, runtime dependency resolution, APEX activation, boot success, or hardware compatibility.
