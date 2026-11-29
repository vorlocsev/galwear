/* SPDX-License-Identifier: GPL-2.0-only
 * Stock Android policy load diagnostic for disposable generic virt only.
 * No setenforce, setcon, exec or Android init transition.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define MAX_POLICY (16U * 1024U * 1024U)

static int enforcing(void)
{
    char buf[8];
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf));
    return close(fd) == 0 && n == 1 && buf[0] == '1';
}

static int read_policy(void **blob, size_t *size)
{
    int fd = open("/galwear-policy", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_size < 32 || st.st_size > MAX_POLICY)
        return 1;
    *size = (size_t)st.st_size;
    *blob = malloc(*size);
    if (!*blob) return 1;
    size_t offset = 0;
    while (offset < *size) {
        ssize_t n = read(fd, (char *)*blob + offset, *size - offset);
        if (n <= 0) return 1;
        offset += (size_t)n;
    }
    return close(fd) != 0;
}

static int report_domain(void)
{
    char buf[256];
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    ssize_t n = read(fd, buf, sizeof(buf)-1);
    if (close(fd) || n <= 0 || n >= (ssize_t)sizeof(buf)-1) return 1;
    if (buf[n-1] == '\0' || buf[n-1] == '\n') --n;
    buf[n] = '\0';
    /* Initial kernel SID maps to kernel domain, not Android init. */
    if (strcmp(buf, "u:r:kernel:s0") != 0) {
        fprintf(stderr, "r800-stock-policy: unexpected-domain=%s\n", buf);
        return 1;
    }
    puts("r800-stock-policy: current-domain=u:r:kernel:s0");
    return 0;
}

#ifdef GALWEAR_WEAR51_DEVTMPFS_CONSOLE
/* Test the actual devtmpfs console, not the inherited rootfs inode.
 * No relabel, policy change, or alternate permissive logging path. */
static int reopen_console(void)
{
    struct stat old, current;
    struct statfs fs;
    if (fstat(STDOUT_FILENO, &old) ||
        mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL))
        return 1;
    int fd = open("/dev/console", O_WRONLY | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return 1;
    if (fstat(fd, &current) || fstatfs(fd, &fs) ||
        !S_ISCHR(current.st_mode) || major(current.st_rdev) != 5 ||
        minor(current.st_rdev) != 1 || current.st_dev == old.st_dev ||
        ((unsigned long)fs.f_type != 0x01021994UL &&
         (unsigned long)fs.f_type != 0x858458f6UL) ||
        dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0) {
        close(fd);
        return 1;
    }
    if (close(fd)) return 1;
    return puts("r800-wear51-console: devtmpfs=ready") < 0;
}
#endif

#ifdef GALWEAR_WEAR51_LABELED_CONSOLE
/* Apply only the donor platform's exact /dev/console context. The host
 * verifies that literal rule against hash-bound original file_contexts.
 * An ordinary SELinux permission denial remains a failed experiment. */
static int label_console(void)
{
    static const char expected[] = "u:object_r:console_device:s0";
    char actual[128];
    struct stat st;
    if (fstat(STDOUT_FILENO, &st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev) != 5 || minor(st.st_rdev) != 1)
        return 1;
    if (fsetxattr(STDOUT_FILENO, "security.selinux", expected, sizeof(expected), 0))
        return 1;
    ssize_t n = fgetxattr(STDOUT_FILENO, "security.selinux", actual, sizeof(actual));
    if (n != (ssize_t)sizeof(expected) || memcmp(actual, expected, sizeof(expected)))
        return 1;
    return puts("r800-wear51-label: console=u:object_r:console_device:s0") < 0;
}
#endif

int main(void)
{
    if (getpid() != 1 || setvbuf(stdout, NULL, _IONBF, 0)) return 1;
    puts("r800-readonly-init: NON-RELEASE smoke image; no eMMC mount, no Wear OS handover");
    struct statfs fs;
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) ||
        mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) ||
        mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) ||
        statfs("/sys/fs/selinux", &fs) || (unsigned long)fs.f_type != 0xf97cff8cUL ||
        !enforcing())
        return 2;
#ifdef GALWEAR_WEAR51_DEVTMPFS_CONSOLE
    if (reopen_console()) return 8;
#endif
    void *blob = NULL;
    size_t size = 0;
    if (read_policy(&blob, &size)) return 3;
    int fd = open("/sys/fs/selinux/load", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 4;
    ssize_t n = write(fd, blob, size);
    if (close(fd) || n != (ssize_t)size) return 5;
    free(blob);
    if (!enforcing()) return 6;
#ifdef GALWEAR_WEAR51_LABELED_CONSOLE
    if (label_console()) return 9;
#endif
    puts("r800-stock-policy: load=PASS enforce=1");
    if (report_domain()) return 7;
    puts("r800-stock-policy: PASS android-init=not-started relabel=not-tested");
    const struct timespec delay = {5, 0};
    unsigned int sequence = 0;
    for (;;) {
        if (!nanosleep(&delay, NULL) && sequence != 0xffffffffU)
            printf("r800-readonly-init: heartbeat %08x\n", ++sequence);
    }
}
