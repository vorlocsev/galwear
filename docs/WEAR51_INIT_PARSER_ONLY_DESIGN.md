# Wear OS 5.1 init parser-only validation design

Status: DESIGN ONLY — NOT IMPLEMENTED, NOT EXECUTED, NON-RELEASE.

Target: Galaxy Watch SM-R800 factory-derived Wear OS 5.1 / Android 15 init configuration.

## Finding

The Android 15 init implementation has a separable configuration-parsing path:

- `Parser::ParseConfigFile/ParseConfig` tokenizes and dispatches sections to registered `SectionParser` implementations.
- `ImportParser::EndFile` resolves imports and recursively calls `Parser::ParseConfig`.
- `ServiceParser::EndSection` validates the service section and adds the resulting `Service` to `ServiceList`.
- `ActionParser` stores action definitions in an `ActionManager`. Parsing alone does not run those actions. Action execution requires an event to be queued and the action manager to execute commands.

Pinned reference baseline for implementation work: AOSP `platform/system/core`, tag `android-15.0.0_r22`. Do not silently substitute `main` or another Android release.

## Required harness shape

Build a host-side test against the pinned Android 15 init sources and their supported host-test dependencies (prefer the upstream `init_tests`/Soong test target rather than reimplementing the parser).

1. Create a private, read-only fixture tree from the exact hash-verified factory RC files and their original path layout. Do not mount or modify a guest boot image.
2. Install only the property values evidenced by the factory property sources. Record every supplied property and its source hash. An unresolved property-expanded import is a hard test failure, not a guessed path.
3. Construct the upstream `Parser` with the Android 15 `ServiceParser`, `ActionParser`, and `ImportParser`, wired to a fresh `ServiceList` and `ActionManager`.
4. Parse the primary init RC and its real import closure in factory order. Include the relevant `/system/etc/init` directory and subsequent partition init directories only when their original contents and ordering are available.
5. Never queue boot/early-init/property events. Never call `ActionManager::ExecuteOneCommand`. Never call `Service::Start`, `Service::StartIfNotDisabled`, or any service-control API.
6. After parsing, inspect `ServiceList` for exactly one `apexd-bootstrap` definition. Record its source RC, executable, class, options, parse errors, duplicate/override status, and whether `reboot_on_failure` is present. Presence in the list proves parser registration only; it does not prove executable availability, linker resolution, APEX activation, or boot success.
7. Add negative controls: a missing import must fail closure validation; a malformed service stanza must produce a parser error; a duplicate service must follow Android 15 duplicate/override rules; an unresolved property import must fail closed.
8. Add an execution sentinel in the fixture (a deliberately invalid or side-effecting action command) and assert that parsing leaves the execution counter at zero. Do not use real service commands as test callbacks.

## Hard safety assertions

The harness must fail if it queues an event, executes an action, starts a service, writes to a guest image, changes SELinux mode, or uses a non-pinned AOSP parser revision.

Required evidence fields:
- `aosp_system_core_tag` and exact source commit/blob hashes
- `factory_sha256`, RC path/hash/context manifest
- supplied property map with provenance
- complete resolved import closure and parse order
- parser error count and detailed diagnostics
- `apexd_bootstrap_registered`
- `action_queue_triggered=false`
- `action_commands_executed=0`
- `services_started=0`
- `guest_image_modified=false`
- `safe_to_flash=false`

## Explicitly out of scope

This test does not execute `apexd-bootstrap`, run `perform_apex_config`, mount/activate APEX packages, start zygote, validate linker namespaces, or establish physical-device compatibility. Those require separate, gated evidence after parser registration and dependency resolution.

Current state remains blocked until this harness is implemented, built against the pinned AOSP source, and run against the exact factory RC set. Existing lexical scans and boot-log observations must not be relabeled as parser verification.

## Pinned Android 15 r22 import semantics

The parser-only harness must model the behavior documented by the exact `android-15.0.0_r22` `platform/system/core` source tree, not a generic line scanner:

- The initial file is `/system/etc/init/hw/init.rc`, unless the boot-time `ro.boot.init_rc` selection is present and evidenced by the factory boot configuration. Do not infer this property from a different partition or from a later runtime observation.
- Imports in a file are processed recursively after that file is parsed.
- A directory import parses that directory's direct contents as config files; it does not recurse into nested directories.
- After the primary init file and its recursive imports, init processes the direct contents of `/system/etc/init/` in alphabetical order, then repeats the directory phase for `/system_ext/etc/init/`, `/vendor/etc/init/`, `/odm/etc/init/`, and `/product/etc/init/`. Imports from each file are recursively handled before moving to the next file.
- Property-expanded paths such as `${ro.hardware}` must be resolved only from a provenance-recorded property map. A missing, conflicting, or ambiguous property value leaves the closure unresolved.
- The legacy `mount_all` import mechanism is deprecated and is not an acceptable substitute for the Android 15 first-stage/second-stage import sequence.
- APEX-contained init files under `/apex/*/etc/*rc` belong to a later APEX activation phase. Their presence must not be used to claim that the pre-activation `apexd-bootstrap` service was registered by the initial factory RC import closure.

Exact reference identity:
- `platform/manifest` tag: `android-platform-15.0.0_r22`
- manifest commit: `af712179ac8b8eb370b78007f58c8fe264ad2726`
- `platform/system/core` tag: `android-15.0.0_r22`
- `init/` source tree: `966088c6e10aa68c05f9b1b55e1c1b27f8b650b0`

These semantics constrain the graph audit; they do not prove the R800 factory image uses the same layout or that any imported service is executable. The factory image's actual paths, inode types, hashes, SELinux labels, and boot properties remain mandatory inputs.


## Pinned r22 host parser build candidate

The exact r22 `init/Android.bp` (blob `ed19b4b865d0a61fabafe5257c155d5ed5744c1e`) exposes a better host-side base than adapting `host_init_verifier`:

- `init_common_sources` includes the upstream parser, import, service, action, service-list, and action-manager implementation files.
- `libinit_host` is a `cc_library_host_static` built from `noop_builtins.cpp` plus `init_common_sources`. It generates `noop_builtin_function_map` and exports the init include directory.
- The library inherits `init_host_defaults`: static `libbase`, `libselinux`, `libpropertyinfoserializer`, `libpropertyinfoparser`; whole-static `libcap`; shared `libcutils`, `liblog`, `libprocessgroup`, `libprotobuf-cpp-lite`; protobuf lite mode.
- Its Soong visibility is restricted to `//system/apex/tools`. A small harness target should therefore be placed in that allowed package (or the pinned build definition must be deliberately and explicitly changed); do not widen visibility silently.
- The separate `host_init_verifier` binary is a build-time verifier with command keyword/arity and service-option checks. It is not itself proof that the required runtime import graph and service registration have been reconstructed from the factory image.

The `ActionManager` API in the pinned r22 source exposes queue and execution operations. The harness must use it only as a storage/registration owner: no `Queue*` method, no `ExecuteOneCommand`, and no event loop. The service list is likewise inspected after parsing only; no service start/control method is permitted.

This is now the preferred implementation candidate, not an implementation result. The exact `noop_builtins.cpp` source body, the allowed-package harness integration, host test wiring, and complete transitive Soong dependency closure still need source-level verification before code is written. No harness has been built or run.


## Verified r22 noop-map and action dispatch boundary

Source inspection (2026-12-19), exact tag `android-15.0.0_r22` in https://android.googlesource.com/platform/system/core/:

| Source path | Git blob SHA |
| --- | --- |
| init/noop_builtins.cpp | c4e140be3aa3163cac091d0eb05085d0070e3ed5 |
| init/host_builtin_map.py | 41c86ac8a2630d7aab87586b76508e99de2f507c |
| init/builtins.cpp | 38aed9c64c52737c2375e62dca99e6b33029fc42 |
| init/action.cpp | 18f636042737c60ad070565b05d8346c2f71058a |

- The noop implementation defines only a successful stub and includes the generated map. The upstream Python generator extracts the marked builtin table, substitutes named check handlers if present, and otherwise substitutes the stub. In this build candidate, use the noop source as its check-handler input, never check_builtins.cpp.
- The builtin table carries the command name, minimum and maximum argument counts, and subcontext flag. Preserve those fields. Generation is not execution, and the source of the runtime table is a generator input rather than a runtime builtins.cpp compilation unit.
- Action::AddCommand resolves the map entry and stores a command. It does not invoke its function. Action::CheckAllCommands calls Command::CheckCommand, which does invoke the stored callback; it is therefore excluded from the strict parser-only phase even when the callback is a noop. Action execution APIs and subcontext execution remain forbidden.
- A successful noop callback alone cannot establish that no dispatch occurred. Require a separate instrumented test variant with a valid registered keyword and arity whose callback increments a counter; the parser-only fixture must leave the count at zero. A test-only direct invocation may establish the sentinel's effectiveness in isolation, not in the factory parse run. An invalid keyword is a separate negative parser control, not an execution sentinel.

Required build-time checks (proposed, NOT RUN):
1. Verify the pinned input blobs and reproduce the generated header with the upstream generator; reject unmapped runtime handlers and compare all keyword/arity/subcontext metadata against the original table.
2. Verify the selected host target's compiled source list excludes runtime builtins.cpp and check_builtins.cpp; confirm the generated noop header is used.
3. Build the production-equivalent host parser target and instrumented host-only sentinel variant, then run positive syntax, invalid keyword/arity, missing import and duplicate/override fixtures separately.
4. Record the generated header SHA-256, exact build graph and command, parser diagnostics, and sentinel counter with test provenance. Do not mark the factory parse complete until actual factory fixtures and import provenance are available.

Remaining blocker: exact r22 system/apex/tools/Android.bp and host_apex_verifier.cc could not be retrieved during this inspection. Non-pinned APEX build definitions are not acceptable substitutes. Host target placement, test linkage and full transitive dependency closure remain unverified. No harness implementation, build, factory parse or device run is claimed. safe_to_flash=false.
