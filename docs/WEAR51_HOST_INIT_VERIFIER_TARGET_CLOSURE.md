# Android 15 r22 host_init_verifier target closure — pinned review

Status: PINNED TARGET DEFINITION VERIFIED — MANIFEST PROJECT CLOSURE INCOMPLETE — NO BUILD — NON-RELEASE.

## Exact source identity

- Manifest release tag: `android-platform-15.0.0_r22`
- Manifest commit: `af712179ac8b8eb370b78007f58c8fe264ad2726`
- `platform/system/core` source tag: `android-15.0.0_r22`
- `init/Android.bp` blob: `ed19b4b865d0a61fabafe5257c155d5ed5744c1e`

Do not conflate the manifest tag with the `system/core` source tag. The target definition below is read from the exact pinned `system/core` tag, not from current master.

## Target definition verified in pinned init/Android.bp

`host_init_verifier`:
- uses `init_host_defaults`;
- compiles `check_builtins.cpp`, `host_import_parser.cpp`, `host_init_verifier.cpp`, `interface_utils.cpp`, plus `init_common_sources`;
- requests generated headers `generated_android_ids` and `generated_stub_builtin_function_map`;
- adds shared libraries `libhidl-gen-utils` and `libhidlmetadata`.

The inherited `init_host_defaults` declares:
- static libraries: `libbase`, `libselinux`, `libpropertyinfoserializer`, `libpropertyinfoparser`;
- whole static library: `libcap`;
- shared libraries: `libcutils`, `liblog`, `libprocessgroup`, `libprotobuf-cpp-lite`;
- protobuf lite generation;
- host support, with Android and Darwin targets disabled.

The same pinned file defines `generated_stub_builtin_function_map` as a genrule. It runs `host_builtin_map.py` over `builtins.cpp` and `check_builtins.cpp`. Its source/tool closure is therefore local to `platform/system/core/init`, subject to Soong's host Python/tool handling.

The pinned `init_common_sources` list includes the init parser, action/service model, tokenizer, subcontext implementation and `subcontext.proto`; it is not a tiny standalone parser source set.

## What this establishes — and what it does not

Established:
- Exact r22 source list and direct module dependencies for the verifier target.
- Exact two generated-header module names.
- One generated header's genrule inputs and command.
- The verifier target itself is materially narrower than a full Android product build.

Not established:
- The project paths and full transitive dependency closure for every declared module.
- The project/module that defines `generated_android_ids`.
- Whether a manifest reduced to only those projects is accepted by Soong without missing module definitions or implicit configuration assumptions.
- Whether host toolchains, prebuilts and generated intermediates can be produced from that reduced checkout.
- Checkout/build disk and RAM measurements for such a reduced checkout.

The manifest `default.xml` has not yet been parsed and enumerated in this review. Therefore no minimal manifest is proposed and no source closure is claimed complete.

## Next technical gate

1. Obtain and parse the exact manifest `default.xml` at commit `af712179ac8b8eb370b78007f58c8fe264ad2726`.
2. Resolve each direct module name to its r22 `Android.bp` definition and project path, recursively following Soong module dependencies and generated modules.
3. Include Soong/build implementation, host prebuilts, Python/genrule tools and any global configuration required to load the graph.
4. Generate a candidate local manifest only after the closure is mechanically derived; validate it with Soong graph generation and reject missing dependencies rather than suppressing them.
5. Measure the isolated checkout and build footprint before choosing runner infrastructure.

## Safety boundary

No Soong build or manifest sync was attempted. No factory image was mounted or modified. No init actions were queued or executed; no services were started. No physical SM-R800 was accessed. SELinux policy remains unchanged. `safe_to_flash=false` remains mandatory.
