# Wear OS 5.1: original init host build gate (NON-RELEASE)

## Evidence as of 2026-12-19

- GalWear HEAD b2b6a1f6adb506c5c39d7859e05745fa5eb54745: 8/8 workflows succeeded.
- Init staging regression: run 50535916876, job 155932716272; log shows 13 tests in 0.249 s, OK.
- This verifies synthetic Git staging only. No C++ compile, C++ test, factory RC parsing or boot has been demonstrated.

## Release-family mismatch — blocking correction (2026-12-20)

The two tags ending in r22 are distinct releases, not aliases. Do not mix their projects.

| Identity | android-15.0.0_r22 (25Q1) | android-platform-15.0.0_r22 (24Q3) |
| --- | --- | --- |
| Release | BP1A.250305.020.A2 | 16599842 / APM1.240918.063 |
| Manifest commit | 5cf1dd6e4bc2717e9101c076b55039835f6e33c6 | af712179ac8b8eb370b78007f58c8fe264ad2726 |
| system/core commit | 00c7fec1bb09f3284aad6a6f96d2f63dfc3650ad | 8a6fdb1054ceed4b7f55e225b56d6d46110a776f |
| init tree | 966088c6e10aa68c05f9b1b55e1c1b27f8b650b0 | 9d49548c4532f158e5199c1bde4b864808916942 |
| init/Android.bp | ed19b4b865d0a61fabafe5257c155d5ed5744c1e | 57e5a681a93a6fa133c44700da3d6ef7efc9c9da |

The 25Q1 candidate uses noop_builtins.cpp and the generated noop map. The 24Q3 libinit_host instead compiles init_host_sources including check_builtins.cpp and host_import_parser.cpp, with HIDL metadata/utilities in its host dependencies. This is a material implementation difference, not just a version label.

References:
- https://github.com/aosp-mirror/platform_manifest/blob/android-15.0.0_r22/default.xml (blob 6d78327a7e330fb8084a095637f87952afd9ec26; default revision is android-15.0.0_r22)
- https://android.googlesource.com/platform/system/core/+/refs/tags/android-15.0.0_r22
- https://android.googlesource.com/platform/system/core/+/refs/tags/android-platform-15.0.0_r22/init/Android.bp
- https://android.googlesource.com/platform/manifest/+/refs/tags/android-platform-15.0.0_r22
- https://android.googlesource.com/platform/build/+/refs/tags/android-platform-15.0.0_r22

**Decision:** retain the 25Q1 tag as the host smoke engineering candidate because it matches the already pinned noop implementation. It is not yet demonstrated to match the actual Wear OS factory build. Verify factory build ID, SDK, fingerprints and provenance before selecting the final runtime reference.

The prior manifest inventory contains mixed-family source observations; it must NOT be used as a build lock. Re-verify external library definitions and all build-tool commits against the 25Q1 manifest. The following confirmed 24Q3 commits are historical reference only, explicitly excluded from the 25Q1 lock:

| Project path (candidate) | 24Q3 commit |
| --- | --- |
| build/make | 036ed7318c036c80940b7905a952ff86d94e65d0 |
| build/soong | 3fe78dc9b32f1ac3f7eb279ae9376d7037b18452 |
| build/blueprint | b7e4d26faf3d5ba4f3972fa9e9b630019720a9d9 |
| build/release | a8f9ce3c32e1222aa08a56cce63881450b54d9bf |
| prebuilts/clang/host/linux-x86 | 921f6da692b1ffc96a0daa7e741373f0089d40b0 |
| prebuilts/go/linux-x86 | 5c1cf4cffb282398e5249238e6aeb060d569ac01 |
| prebuilts/build-tools | d91d878ca61f179f08161888beab574aa38bcddd |
| external/googletest | c05eedac6f5e4a88876bfd963ca846fe3ebf595d |
| prebuilts/jdk/jdk21 | f6724e2773b5f283e72736d9e1155408020da660 |

The 24Q3 Clang repository README identifies clang-r522817; do not infer the 25Q1 selection from it.

## Build environment and pinned sources

Use a disposable non-root Linux x86_64 build host with an already synchronized AOSP tree. The normal hosted ubuntu-24.04 workflow is not a suitable assumption for a full checkout. AOSP's general recommendation is 400 GB free storage for checkout plus full build; the actual storage requirement for this individual host module is not measured.

References:
- https://source.android.com/docs/setup/start/requirements
- https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- https://android.googlesource.com/platform/manifest/+/refs/tags/android-15.0.0_r22
- https://android.googlesource.com/platform/system/core/+/refs/tags/android-15.0.0_r22/init/Android.bp

Pinned engineering-candidate manifest commit: 5cf1dd6e4bc2717e9101c076b55039835f6e33c6.
Pinned core init tree: 966088c6e10aa68c05f9b1b55e1c1b27f8b650b0.
Verify the full repo manifest and project revisions before building. The staging tool checks system/core, not the other AOSP repositories. Do not treat local tags alone as proof of the complete build graph.

## Manual build candidate (not run)

Do not run this candidate procedure until a consistent 25Q1 dependency lock and available build environment are verified.

Run from an isolated Linux host, with GALWEAR and AOSP set to absolute paths for separate clean checkouts. No automatic sync or cloud runner provisioning is authorized by this document.

```sh
test "$(git -C "$AOSP/.repo/manifests" rev-parse HEAD)" = 5cf1dd6e4bc2717e9101c076b55039835f6e33c6
cd "$AOSP"
repo manifest -r -o /absolute/evidence/resolved-manifest.xml
repo status
# Review project revisions and cleanliness before continuing.
python3 "$GALWEAR/tools/wear51/prepare_init_parser_smoke.py" --aosp-root "$AOSP"
python3 "$GALWEAR/tools/wear51/prepare_init_parser_smoke.py" --aosp-root "$AOSP" --apply
source build/envsetup.sh
# Select an available host-build configuration from this exact checkout;
# do not silently substitute a target from main or a different Android tag.
lunch <verified-r22-product-release-variant>
m galwear_init_parser_smoke
```

The lunch placeholder is intentional: exact product/release availability has not been confirmed. Do not execute it literally. Confirm the installed host-test path from the actual build output. Do not use adb, atest device execution, flashing, guest init, or a full Android target build. Execute only the resulting synthetic host test binary as a non-root user in the disposable host and record its GTest XML result. Verify its architecture, linked libraries and SHA-256 before execution; no unrelated artifacts should be interpreted as the test binary.

## Acceptance

1. Capture pinned resolved manifest, preflight output, exact selected product/release/variant, build command, build exit code and full log.
2. Verify the Soong graph uses the host-only module and libinit_host, not runtime builtins.cpp or check_builtins.cpp as compiled units. Verify the generated noop header and its hash.
3. Resolve any compile/link errors without widening upstream visibility or replacing the pinned parser with a reimplementation.
4. Confirm all four named SyntheticServiceParserTest cases pass with zero skipped, errors, or failures; capture XML and binary SHA-256.
5. Mark host smoke verified only after evidence is inspected for this exact GalWear and AOSP revision. This still does not establish import closure, action dispatch instrumentation, factory registration or actual boot.

Current blocker: no verified AOSP build host or compiled artifact is available in the current integration. A manual build environment is required unless a suitably provisioned, isolated online runner and pinned source checkout become available. No paid resources were provisioned, no device actions taken, no upstream repositories edited.

safe_to_flash=false
