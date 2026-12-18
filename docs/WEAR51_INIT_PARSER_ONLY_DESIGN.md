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
