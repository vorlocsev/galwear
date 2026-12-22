/* SPDX-License-Identifier: GPL-2.0-only
 *
 * SM-R800 NON-RELEASE minimal AArch64 /init for offline compile smoke testing.
 *
 * No filesystem mounts, block device access, framebuffer writes, persistent
 * logging, power management changes or handover to the historical /data
 * startup. Only writes a startup marker and numbered heartbeat messages to
 * the kernel-provided stdout, plus anonymous memory and local IPC tests,
 * sleeping between heartbeats. NOT a functional Wear OS or hardware boot guarantee.
 */
typedef unsigned long u64;
typedef long s64;

struct tiny_timespec {
    s64 seconds;
    s64 nanoseconds;
};

/* Linux AArch64 syscall #64, output only to already-open stdout. */
static s64 console_write(const char *buffer, u64 bytes)
{
    register s64 x0 asm("x0") = 1;
    register s64 x1 asm("x1") = (s64)buffer;
    register s64 x2 asm("x2") = (s64)bytes;
    register s64 x8 asm("x8") = 64;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x8)
                 : "memory");
    return x0;
}

/* Linux AArch64 syscall #101, idle without busy-looping. */
static s64 idle_sleep(const struct tiny_timespec *interval)
{
    register s64 x0 asm("x0") = (s64)interval;
    register s64 x1 asm("x1") = 0;
    register s64 x8 asm("x8") = 101;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x8)
                 : "memory");
    return x0;
}

/* Only anonymous memory and process-local IPC; no disk paths or mounts. */
static s64 syscall4(s64 number, s64 a, s64 b, s64 c, s64 d)
{
    register s64 x0 asm("x0") = a;
    register s64 x1 asm("x1") = b;
    register s64 x2 asm("x2") = c;
    register s64 x3 asm("x3") = d;
    register s64 x8 asm("x8") = number;
    asm volatile("svc #0" : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static int probe_memfd(void)
{
    static const char name[] = "galwear-init-ipc";
    s64 fd = syscall4(279, (s64)name, 3, 0, 0); /* memfd_create */
    if (fd < 0)
        return 0;
    int passed = syscall4(46, fd, 4096, 0, 0) == 0 &&
                 syscall4(25, fd, 1033, 6, 0) == 0 &&
                 syscall4(25, fd, 1034, 0, 0) == 6;
    (void)syscall4(57, fd, 0, 0, 0);
    return passed;
}

static int probe_eventfd(void)
{
    u64 value = 0;
    s64 fd = syscall4(19, 1, 02004000, 0, 0); /* CLOEXEC | NONBLOCK */
    if (fd < 0)
        return 0;
    int passed = syscall4(63, fd, (s64)&value, sizeof(value), 0) == 8 &&
                 value == 1;
    (void)syscall4(57, fd, 0, 0, 0);
    return passed;
}

static int probe_futex(void)
{
    unsigned int word = 1;
    /* WAIT_PRIVATE with a mismatching value must return -EAGAIN. */
    return syscall4(98, (s64)&word, 128, 0, 0) == -11 &&
           syscall4(98, (s64)&word, 129, 1, 0) == 0;
}

#define REPORT_PROBE(name, passed) do { \
    static const char yes[] = "r800-readonly-init: " name "=PASS\n"; \
    static const char no[] = "r800-readonly-init: " name "=FAIL\n"; \
    if (passed) (void)console_write(yes, sizeof(yes) - 1); \
    else (void)console_write(no, sizeof(no) - 1); \
} while (0)

__attribute__((noreturn))
void _start(void)
{
    static const char message[] =
        "r800-readonly-init: NON-RELEASE smoke image; "
        "no eMMC mount, no Wear OS handover\n";
    const struct tiny_timespec interval = {5, 0};
    static const char hex[] = "0123456789abcdef";
    char heartbeat[] = "r800-readonly-init: heartbeat 00000000\n";
    unsigned int sequence = 0;

    (void)console_write(message, sizeof(message) - 1);
    REPORT_PROBE("memfd_sealing", probe_memfd());
    REPORT_PROBE("eventfd", probe_eventfd());
    REPORT_PROBE("futex", probe_futex());
    for (;;) {
        if (idle_sleep(&interval) != 0)
            continue;
        if (sequence == 0xffffffffU)
            continue;
        ++sequence;
        for (unsigned int i = 0; i < 8; ++i)
            heartbeat[sizeof(heartbeat) - 10 + i] = hex[(sequence >> (28 - 4 * i)) & 15U];
        (void)console_write(heartbeat, sizeof(heartbeat) - 1);
    }
}
