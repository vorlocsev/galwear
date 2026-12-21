# Android 15 kernel compatibility review

Target: SM-R800, historical Exynos 9110 Linux 4.19. This is an experimental compatibility investigation, not a supported Android 15 launch kernel or a certification claim.

| Area | Existing evidence | Required next evidence |
| --- | --- | --- |
| ARM64 and AArch32 | Source Kconfig | Effective config and execution of native ABI probes |
| Binder | Static binder,hwbinder,vndbinder nodes configured | Android 15 libbinder transaction and ioctl compatibility |
| Binderfs | Disabled | Determine target init configuration and whether static nodes suffice |
| Memory | memfd, ashmem, PSI configured | Target bionic and framework runtime probes, sealing and pressure behavior |
| Cgroups | Partial controller support | Compare target task profiles and cgroup mounts with actual kernel |
| Filesystems | EXT4 enabled, EROFS disabled | Validate target image format and mount behavior |
| SELinux | Enabled | Target policy version, hooks, labeling and enforcing boot |
| Graphics | Framebuffer enabled, DRM disabled | Validate existing HWC/gralloc buffer and fence interfaces |
| Storage | EXT4 encryption disabled | Evaluate fscrypt, device mapper and target vold requirements |
| Syscalls | Unverified | Compare exact target bionic syscall usage and runtime fallback behavior |
| Security | Historical 4.19 base | Review patch provenance, security maintenance and unsupported interfaces |

## Gates

1. Pin exact AOSP Android 15 source revision and target userspace ABI.
2. Collect effective kernel configuration and source-level interface evidence.
3. Identify gaps against that revision; do not assume every disabled symbol is mandatory.
4. Test isolated ABI probes before framework integration.
5. Keep hardware boot, recovery, release and flashing gates independent.

No kernel changes, device contact, or flashing authorized by this document.
