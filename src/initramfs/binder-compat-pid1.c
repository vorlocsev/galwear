/* SPDX-License-Identifier: GPL-2.0-only
 * AArch64 PID1 for generic QEMU only. Embedded static ARM32 diagnostic.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
extern const unsigned char arm32_probe[];
extern const size_t arm32_probe_size;
_Static_assert(sizeof(void *) == 8, "AArch64 PID1 required");

int main(void)
{
    if (getpid() != 1 || setvbuf(stdout, NULL, _IONBF, 0))
        return 1;
    puts("r800-readonly-init: NON-RELEASE smoke image; no eMMC mount, no Wear OS handover");
    if (arm32_probe_size < 128 || arm32_probe_size > 1024*1024 ||
        mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL))
        return 2;
    const char *path = "/data/arm32-binder-probe";
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0700);
    if (fd < 0)
        return 3;
    size_t off = 0;
    while (off < arm32_probe_size) {
        ssize_t n = write(fd, arm32_probe + off, arm32_probe_size - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 4;
        off += (size_t)n;
    }
    if (fchmod(fd, 0500) || close(fd))
        return 5;
    pid_t child = fork();
    if (child == 0) {
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    int status;
    if (child < 0 || waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status))
        return 6;
    if (unlink(path) || umount("/dev"))
        return 7;
    puts("r800-compat: child exit=0 cleanup=PASS");
    const struct timespec delay = {5, 0};
    for (unsigned int seq = 0;;) {
        if (!nanosleep(&delay, NULL) && seq != 0xffffffffU)
            printf("r800-readonly-init: heartbeat %08x\n", ++seq);
    }
}
