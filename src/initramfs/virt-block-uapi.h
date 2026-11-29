/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef GALWEAR_VIRT_BLOCK_UAPI_H
#define GALWEAR_VIRT_BLOCK_UAPI_H
#include <sys/ioctl.h>
/* Linux UAPI BLKROGET from linux/fs.h. Import only this ioctl, because
 * recent Linux headers and older glibc sys/mount.h define the same
 * mount flags. Donor CI checks this value against the target headers. */
#define GALWEAR_BLKROGET _IO(0x12, 94)
#endif
