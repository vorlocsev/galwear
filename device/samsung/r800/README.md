# SM-R800 AOSP Android 15 bring-up

Status: planning scaffold; not buildable or flashable.

Target: Samsung Galaxy Watch SM-R800, Exynos 9110, ARM64 kernel. Userspace ABI remains unverified.

Proposed product: aosp_r800. Do not register an active lunch target until BoardConfig and product inheritance are validated against an exact AOSP Android 15 revision.

## Required evidence before activation

- Kernel architecture, configuration and Android userspace ABI.
- Boot image format, bootloader requirements and recovery procedure.
- Actual partition layout, filesystem formats and image size limits.
- Android 15 kernel/userspace interface compatibility.
- Existing HAL adapters and their build dependencies.
- SELinux and VINTF configuration.

Do not invent partition offsets or sizes. Do not include proprietary Pixel Watch binaries. No flashing or release is authorized by this scaffold.
