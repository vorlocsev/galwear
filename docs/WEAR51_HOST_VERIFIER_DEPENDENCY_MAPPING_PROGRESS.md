# Wear OS 5.1 host verifier dependency mapping — progress

Status: PARTIAL SOURCE EVIDENCE — NO COMPLETE PROJECT CLOSURE — NO BUILD — NON-RELEASE.

Baseline:
- AOSP manifest tag: `android-platform-15.0.0_r22`
- Manifest commit: `af712179ac8b8eb370b78007f58c8fe264ad2726`
- Target source tag: `platform/system/core:android-15.0.0_r22`
- Target file: `system/core/init/Android.bp`
- Target blob: `ed19b4b865d0a61fabafe5257c155d5ed5744c1e`

## Confirmed target facts

The pinned target definition declares:
- `host_init_verifier` with `init_common_sources` and four verifier-specific C++ files.
- Direct static dependencies: `libbase`, `libselinux`, `libpropertyinfoserializer`, `libpropertyinfoparser`.
- Whole-static dependency: `libcap`.
- Direct shared dependencies inherited from `init_host_defaults`: `libcutils`, `liblog`, `libprocessgroup`, `libprotobuf-cpp-lite`.
- Additional shared dependencies on the binary: `libhidl-gen-utils`, `libhidlmetadata`.
- Generated headers: `generated_android_ids` and `generated_stub_builtin_function_map`.
- The latter is a local genrule using `host_builtin_map.py`, `builtins.cpp`, and `check_builtins.cpp`.

The exact `init_common_sources` list includes the parser, action/service model, tokenizer, subcontext implementation, and `subcontext.proto`. This is not a one-file parser target.

## Project mapping progress

| Dependency / input | Current evidence | Status |
|---|---|---|
| `host_init_verifier` and `generated_stub_builtin_function_map` | `system/core/init/Android.bp`, exact r22 blob above | Confirmed: `platform/system/core` |
| `libhidl-gen-utils` | Exact r22 `platform/system/tools/hidl/Android.bp` exists; its module graph and nested utils definition still need inspection | Project identified; module closure incomplete |
| `libhidlmetadata` | Not yet matched to an exact r22 defining module | Unresolved |
| `libpropertyinfoserializer` | Not yet matched to an exact r22 defining module | Unresolved |
| `libpropertyinfoparser` | Not yet matched to an exact r22 defining module | Unresolved |
| `generated_android_ids` | Referenced by target, defining module not yet identified | Unresolved |
| `libbase`, `libselinux`, `libcap`, `libcutils`, `liblog`, `libprocessgroup`, `libprotobuf-cpp-lite` | Known module names, exact r22 defining files and recursive project closure not yet recorded in this inventory | Unresolved for closure |

The r22 `system/tools/hidl/Android.bp` declares host HIDL generator modules and references `libhidl-gen-utils`; this confirms the project is relevant but does not, by itself, prove the complete provider graph for the verifier. Do not treat this as a completed mapping.

## Next mechanical steps

1. Inspect the exact r22 `system/tools/hidl` root and `utils` Android.bp files; resolve the definition and transitive dependencies of `libhidl-gen-utils`.
2. Find exact r22 definitions for `libhidlmetadata`, `libpropertyinfoserializer`, `libpropertyinfoparser`, and `generated_android_ids`.
3. Map every direct module to its manifest project path.
4. Recursively traverse `static_libs`, `shared_libs`, `whole_static_libs`, `header_libs`, generated headers, genrule tools, proto tools, and host prebuilts.
5. Compare the mechanically derived project set with the pinned manifest before proposing a reduced manifest.
6. Do not run Soong until the graph is complete and the runner capacity is justified.

## Safety boundary

No repo sync, Soong build, factory image mount/write, init action execution, service start, or physical SM-R800 access was performed. SELinux policy remains unchanged. `safe_to_flash=false` remains mandatory.

## Pinned upstream references

- `system/core/init/Android.bp`: https://android.googlesource.com/platform/system/core/+/refs/tags/android-15.0.0_r22/init/Android.bp
- `system/tools/hidl/Android.bp`: https://android.googlesource.com/platform/system/tools/hidl/+/refs/tags/android-platform-15.0.0_r22/Android.bp
- Manifest tag: https://android.googlesource.com/platform/manifest/+/refs/tags/android-platform-15.0.0_r22
