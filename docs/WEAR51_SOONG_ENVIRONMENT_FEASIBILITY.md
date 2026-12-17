# Android 15 r22 Soong environment feasibility

Status: ENVIRONMENT CONSTRAINTS VERIFIED — MINIMAL SOURCE CLOSURE NOT YET PROVEN — NO BUILD — NON-RELEASE.

## Pinned manifest identity

The AOSP manifest repository publishes the Android Platform 15.0.0 Release 22 manifest as tag `android-platform-15.0.0_r22`, resolving to commit:

- `platform/manifest`: `af712179ac8b8eb370b78007f58c8fe264ad2726`
- Manifest tag object: `722d92d347624e6ac110f6c6c495a37bc0c240a5`

This is the manifest baseline corresponding to the previously reviewed `platform/system/core` source tag `android-15.0.0_r22`. Keep these two tag names distinct.

A candidate exact manifest initialization is:

```sh
repo init --partial-clone --no-use-superproject \
  -b android-platform-15.0.0_r22 \
  -u https://android.googlesource.com/platform/manifest
```

This command is a pinned-source proposal, not a completed sync or validated build recipe.

## Host capacity constraint

Current official AOSP setup documentation specifies a 64-bit x86 Linux workstation, at least 400 GB free disk (250 GB checkout plus 150 GB build output), and at least 64 GB RAM for the documented full source/build workflow.

Current standard GitHub-hosted Linux runners provide 4 CPUs, 16 GB RAM, and 14 GB SSD for public repositories. The standard runner therefore cannot host the documented full AOSP checkout/build. The existing Factory Intake `ubuntu-22.04` runner is not an AOSP build environment and must not be treated as one.

Sources:
- https://source.android.com/docs/setup/start/requirements
- https://source.android.com/docs/setup/download
- https://source.android.com/docs/setup/build
- https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- https://android.googlesource.com/platform/manifest/+/refs/tags/android-platform-15.0.0_r22

## Decision

Do not add a Soong build job to the current standard GitHub-hosted runner and do not start a full manifest sync there. The documented capacity mismatch is decisive for a full checkout/build.

A smaller host-target-only build might still be possible, but it is not established by the current evidence. Before selecting infrastructure, derive and verify the complete source/project closure needed by:
- `host_init_verifier` and its init common sources;
- generated modules `generated_android_ids` and `generated_stub_builtin_function_map`;
- all transitive Soong modules and prebuilts for the declared host libraries;
- the pinned build/Soong implementation and required host tools.

Only after that closure is proven should we choose between a minimal pinned manifest on a suitably provisioned self-hosted runner and a dedicated remote build host. A container image alone does not solve source checkout, generated-module, memory, or disk requirements. Do not select an unpinned third-party AOSP image as a substitute for the r22 source baseline.

## Next gate

1. Parse the pinned manifest's project list and map the target's transitive Soong dependencies to project paths.
2. Prove whether a minimal manifest can generate all required modules without `ALLOW_MISSING_DEPENDENCIES` or silently skipped projects.
3. Estimate checkout and build disk/RAM from an actual dry-run or measured isolated checkout.
4. Only then author a dedicated workflow/runner definition and attempt the unchanged upstream `host_init_verifier` target.

## Safety

No build was attempted. No factory image was mounted or modified. No init actions were queued or executed; no services were started. No physical SM-R800 was accessed. SELinux policy remains unchanged. `safe_to_flash=false` remains mandatory.
