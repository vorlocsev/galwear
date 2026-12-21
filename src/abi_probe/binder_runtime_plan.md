# Binder runtime acceptance

Host and Android cross-build success are compilation evidence only.

## Reference runtime
Use an isolated Android API 35 emulator with a matching native ABI. Record build fingerprint, uname, ABI list, probe SHA256 and exit status. Never label emulator evidence as R800 evidence.

## Transaction test
Build an isolated native service and client against the public NDK Binder API (libbinder_ndk). Use a dedicated test service name, never replace an existing service. The service echoes a bounded nonce and returns a deterministic status. Require distinct client and server PIDs, a matching reply, and bounded timeouts. Test wrong interface token, server exit and client cleanup. If service registration is denied, report blocked rather than weakening SELinux or modifying system service policy.

## R800 acceptance
Repeat on an explicitly authorized test boot with verified recovery readiness. Record kernel build identity and actual process ABI. Test both ABIs only if supported by target userspace. Keep Binder, HwBinder and vendor Binder results separate; absent optional nodes are not proof of global Binder failure.

No flashing, device contact, SELinux changes or runtime execution performed by this plan.
