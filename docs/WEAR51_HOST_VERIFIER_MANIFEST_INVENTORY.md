# Android 15 r22 host verifier manifest inventory — partial

Status: PINNED MANIFEST RETRIEVED — INITIAL PROJECT MAPPING VERIFIED — TRANSITIVE CLOSURE INCOMPLETE — NO BUILD — NON-RELEASE.

## Exact manifest input

- Manifest tag: `android-platform-15.0.0_r22`
- Manifest commit: `af712179ac8b8eb370b78007f58c8fe264ad2726`
- Manifest tree: `0fae13c8d89980367166173b7dbf29e8ec1ebc64`
- `default.xml` blob: `271436fb6db856e608ee9656d62ae93392ea96f2`

The pinned `default.xml` is now accessible and its project entries can be inspected. It is not yet locally parsed into a machine-generated inventory; no claim is made that the entire XML was mechanically parsed in this step.

## Project paths confirmed in the pinned manifest

The following exact project paths occur in the pinned manifest:

| Project path | Relevance to verifier target |
|---|---|
| `system/core` | Owns `init/Android.bp`, verifier sources and the stub builtin-map genrule |
| `system/libbase` | Candidate owner for direct module `libbase` |
| `external/selinux` | Candidate owner for direct module `libselinux` |
| `external/libcap` | Candidate owner for direct module `libcap` |
| `system/logging` | Candidate provider for logging modules |
| `system/libhidl` | HIDL metadata/library project |
| `system/tools/hidl` | HIDL generator utility project |

The project path entries above are verified against the pinned manifest. The candidate module-to-project associations still require exact r22 `Android.bp` definition checks before they can be treated as resolved module ownership.

## Still unresolved

- Exact r22 defining files and project paths for `libcutils`, `libprocessgroup`, `libprotobuf-cpp-lite`, `libpropertyinfoserializer`, and `libpropertyinfoparser`.
- Exact owner of generated module `generated_android_ids`.
- Full transitive `static_libs`, `shared_libs`, `whole_static_libs`, `header_libs`, generated headers, genrule tools and proto compiler dependencies.
- Soong bootstrap and host prebuilt closure, including any global build configuration needed to load the graph.
- A mechanically validated reduced manifest and measured checkout/build footprint.

The manifest includes the broad AOSP project catalogue; simply selecting the direct projects listed above would not establish a buildable source closure.

## Next gate

Resolve every direct module against exact r22 module definitions, then recursively follow dependencies and generated inputs. Only after that should a candidate local manifest be generated and checked with Soong graph generation. Missing modules must remain hard failures; do not mask them with stub modules or host-system libraries.

## Safety boundary

No manifest sync or Soong build was attempted. No factory image was mounted or modified. No init actions were queued or executed; no services were started. No physical SM-R800 was accessed. SELinux policy remains unchanged. `safe_to_flash=false` remains mandatory.
