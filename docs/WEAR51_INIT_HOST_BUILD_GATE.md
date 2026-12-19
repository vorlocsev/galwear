# Wear OS 5.1: original init host build gate (NON-RELEASE)

## Evidence as of 2026-12-19

- GalWear HEAD b2b6a1f6adb506c5c39d7859e05745fa5eb54745: 8/8 workflows succeeded.
- Init staging regression: run 50535916876, job 155932716272; log shows 13 tests in 0.249 s, OK.
- This verifies synthetic Git staging only. No C++ compile, C++ test, factory RC parsing or boot has been demonstrated.

## Build environment and pinned sources

Use a disposable non-root Linux x86_64 build host with an already synchronized AOSP tree. The normal hosted ubuntu-24.04 workflow is not a suitable assumption for a full checkout. AOSP's general recommendation is 400 GB free storage for checkout plus full build; the actual storage requirement for this individual host module is not measured.

References:
- https://source.android.com/docs/setup/start/requirements
- https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- https://android.googlesource.com/platform/manifest/+/refs/tags/android-platform-15.0.0_r22
- https://android.googlesource.com/platform/system/core/+/refs/tags/android-15.0.0_r22/init/Android.bp

Pinned manifest commit: af712179ac8b8eb370b78007f58c8fe264ad2726.
Pinned core init tree: 966088c6e10aa68c05f9b1b55e1c1b27f8b650b0.
Verify the full repo manifest and project revisions before building. The staging tool checks system/core, not the other AOSP repositories. Do not treat local tags alone as proof of the complete build graph.

## Manual build candidate (not run)

Run from an isolated Linux host, with GALWEAR and AOSP set to absolute paths for separate clean checkouts. No automatic sync or cloud runner provisioning is authorized by this document.

```sh
test "$(git -C "$AOSP/.repo/manifests" rev-parse HEAD)" = af712179ac8b8eb370b78007f58c8fe264ad2726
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
