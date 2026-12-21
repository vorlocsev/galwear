#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(void) {
    const char *nodes[] = {"/dev/binder", "/dev/hwbinder", "/dev/vndbinder"};
    int all = 1;
    printf("{\"pointer_bits\":%zu,\"expected_protocol\":%d,\"nodes\":[",
           sizeof(void *) * 8, BINDER_CURRENT_PROTOCOL_VERSION);
    for (unsigned i = 0; i < sizeof(nodes)/sizeof(nodes[0]); ++i) {
        struct binder_version v = {0};
        int fd = open(nodes[i], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        int error = fd < 0 ? errno : 0;
        int exchange_error = 0, exchange_tested = 0;
        struct binder_write_read exchange = {0};
        if (fd >= 0) {
            if (ioctl(fd, BINDER_VERSION, &v) < 0) error = errno;
            if (!error && v.protocol_version == BINDER_CURRENT_PROTOCOL_VERSION) {
                exchange_tested = 1;
                if (ioctl(fd, BINDER_WRITE_READ, &exchange) < 0) exchange_error = errno;
            }
            close(fd);
        }
        int ok = !error && v.protocol_version == BINDER_CURRENT_PROTOCOL_VERSION;
        int exchange_ok = exchange_tested && !exchange_error &&
            !exchange.write_consumed && !exchange.read_consumed;
        all &= ok && exchange_ok;
        printf("%s{\"path\":\"%s\",\"errno\":%d,\"protocol\":%d,\"matches\":%s,\"empty_exchange_tested\":%s,\"empty_exchange_errno\":%d,\"empty_exchange_passed\":%s}",
               i ? "," : "", nodes[i], error, v.protocol_version, ok ? "true" : "false",
               exchange_tested ? "true" : "false", exchange_error, exchange_ok ? "true" : "false");
    }
    printf("],\"transactions_tested\":false,\"android15_compatibility_verified\":false}\n");
    return !all;
}
