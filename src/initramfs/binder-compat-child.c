/* SPDX-License-Identifier: GPL-2.0-only
 * ARM32 static diagnostic for a private full-system QEMU guest only.
 */
#define _GNU_SOURCE
#include <sys/types.h>
#include <linux/android/binder.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

_Static_assert(sizeof(void *) == 4, "ARM32 userspace required");
_Static_assert(sizeof(struct binder_write_read) == 48, "64-bit Binder wire ABI");
_Static_assert(sizeof(struct binder_transaction_data) == 64, "64-bit Binder wire ABI");
_Static_assert(BINDER_CURRENT_PROTOCOL_VERSION == 8, "Binder v8");
extern int binder_roundtrip(void);

int main(void)
{
    if (getppid() != 1 || setvbuf(stdout, NULL, _IONBF, 0))
        return 1;
    puts("r800-compat: arm32 pointer-bits=32 binder-wire-bits=64");
    int fd = open("/dev/binder", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    struct binder_version v = {-1};
    uint32_t threads = 1;
    if (fd < 0 || fstat(fd, &st) || !S_ISCHR(st.st_mode) ||
        ioctl(fd, BINDER_VERSION, &v) || v.protocol_version != 8 ||
        ioctl(fd, BINDER_SET_MAX_THREADS, &threads))
        return 2;
    void *p = mmap(NULL, 65536, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED || munmap(p, 65536) || close(fd))
        return 3;
    puts("r800-compat: binder version=8 mmap=PASS");
    if (binder_roundtrip())
        return 4;
    puts("r800-compat: ARM32_BINDER_ROUNDTRIP_PASS");
    return 0;
}
