/* SPDX-License-Identifier: GPL-2.0-only
 * Userspace adapter for the unmodified pinned vendor Binder UAPI.
 * The kernel header uses __packed on binder_handle_cookie without
 * defining it for standalone userspace. Supply the actual attribute,
 * not a tentative object definition or a linker workaround.
 */
#ifndef GALWEAR_BINDER_USERSPACE_UAPI_H
#define GALWEAR_BINDER_USERSPACE_UAPI_H

#include <sys/types.h>
#include <stddef.h>

#ifndef __packed
#define __packed __attribute__((__packed__))
#define GALWEAR_DEFINED_PACKED 1
#endif
#include <linux/android/binder.h>
#ifdef GALWEAR_DEFINED_PACKED
#undef __packed
#undef GALWEAR_DEFINED_PACKED
#endif

_Static_assert(sizeof(binder_uintptr_t) == 8, "Binder v8 pointer wire width");
_Static_assert(sizeof(struct binder_handle_cookie) == 12,
               "Packed handle/cookie wire size");
_Static_assert(offsetof(struct binder_handle_cookie, cookie) == 4,
               "Packed handle/cookie wire offset");

#endif
