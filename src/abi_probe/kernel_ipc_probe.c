#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <unistd.h>

static int memfd_probe(void) {
#ifdef SYS_memfd_create
    int fd = syscall(SYS_memfd_create, "galwear-probe", 3U);
    if (fd < 0) return 0;
    int ok = ftruncate(fd, 4096) == 0 &&
        fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) == 0;
    close(fd);
    return ok;
#else
    return 0;
#endif
}
static int event_probe(void) {
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd < 0) return 0;
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) { close(fd); return 0; }
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = fd};
    uint64_t value = 1, received = 0;
    int ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0 &&
        write(fd, &value, sizeof(value)) == sizeof(value) &&
        epoll_wait(ep, &ev, 1, 1000) == 1 &&
        (ev.events & EPOLLIN) && ev.data.fd == fd &&
        read(fd, &received, sizeof(received)) == sizeof(received) &&
        received == 1;
    close(ep); close(fd);
    return ok;
}
static int futex_probe(void) {
    uint32_t word = 0;
    errno = 0;
    long result = syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 1, NULL, NULL, 0);
    return result == -1 && errno == EAGAIN &&
        syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0;
}
int main(void) {
    int m = memfd_probe(), e = event_probe(), f = futex_probe();
    printf("{\"pointer_bits\":%zu,\"memfd_sealing\":%s,\"eventfd_epoll\":%s,\"futex\":%s,\"android15_compatibility_verified\":false}\n",
        sizeof(void *) * 8, m ? "true" : "false", e ? "true" : "false", f ? "true" : "false");
    return !(m && e && f);
}
