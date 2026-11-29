/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated generic-virt diagnostic. Original policy, enforcing, normal
 * executable-label transition. Never starts original Android init or services.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define TARGET "/system/bin/init"
#define MAX_POLICY (16U*1024U*1024U)

static int read_equals(const char *path, const char *expected)
{
    char buf[256];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf)-1);
    if (close(fd) || n <= 0 || n >= (ssize_t)sizeof(buf)-1) return 0;
    while (n > 0 && (buf[n-1] == '\0' || buf[n-1] == '\n')) --n;
    buf[n] = '\0';
    return strcmp(buf, expected) == 0;
}

static int label(const char *path, const char *context)
{
    char buf[256];
    size_t size = strlen(context)+1;
    if (lsetxattr(path, "security.selinux", context, size, 0)) return 1;
    ssize_t n = lgetxattr(path, "security.selinux", buf, sizeof(buf));
    return n != (ssize_t)size || memcmp(buf, context, size);
}

static int load_policy(void)
{
    struct stat st;
    int fd = open("/galwear-policy", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_size < 32 || st.st_size > MAX_POLICY) return 1;
    size_t size = (size_t)st.st_size, off = 0;
    char *buf = malloc(size);
    if (!buf) return 1;
    while (off < size) {
        ssize_t n = read(fd, buf+off, size-off);
        if (n <= 0) return 1;
        off += (size_t)n;
    }
    if (close(fd)) return 1;
    fd = open("/sys/fs/selinux/load", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    ssize_t n = write(fd, buf, size);
    free(buf);
    return close(fd) || n != (ssize_t)size;
}

static int emit(int fd, const char *message)
{
    char line[256];
    int n = snprintf(line, sizeof(line), "<6>%s\n", message);
    return n <= 0 || n >= (int)sizeof(line) || write(fd, line, (size_t)n) != n;
}

static int second_stage(void)
{
    if (!read_equals("/proc/self/attr/current", "u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce", "1")) return 21;
    /* Android first stage uses tmpfs /dev; no devtmpfs relabel workaround. */
    if (label("/dev/kmsg", "u:object_r:kmsg_device:s0")) return 22;
    int fd = open("/dev/kmsg", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev) != 1 || minor(st.st_rdev) != 11) return 23;
    if (emit(fd, "r800-wear51-transition: domain=u:r:init:s0 enforce=1") ||
        emit(fd, "r800-wear51-transition: PASS diagnostic-only stock-init=not-started")) return 24;
    const struct timespec delay = {5,0};
    unsigned int seq = 0;
    for (;;) {
        if (!nanosleep(&delay,NULL) && seq != 0xffffffffU) {
            char beat[100];
            if (!read_equals("/proc/self/attr/current","u:r:init:s0") ||
                !read_equals("/sys/fs/selinux/enforce","1")) return 25;
            snprintf(beat,sizeof(beat),"r800-readonly-init: heartbeat %08x",++seq);
            if (emit(fd,beat)) return 26;
        }
    }
}

int main(int argc, char **argv)
{
    if (getpid()!=1 || setvbuf(stdout,NULL,_IONBF,0)) return 1;
    if (argc==2 && !strcmp(argv[1],"--diagnostic-second-stage")) return second_stage();
    if (argc!=1) return 2;
    puts("r800-readonly-init: NON-RELEASE smoke image; no eMMC mount, no Wear OS handover");
    struct statfs fs;
    if (mount("proc","/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) ||
        mount("sysfs","/sys","sysfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) ||
        mount("selinuxfs","/sys/fs/selinux","selinuxfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) ||
        statfs("/sys/fs/selinux",&fs) || (unsigned long)fs.f_type!=0xf97cff8cUL ||
        mount("tmpfs","/dev","tmpfs",MS_NOSUID|MS_NOEXEC,"mode=0755,size=4m") ||
        mknod("/dev/kmsg",S_IFCHR|0600,makedev(1,11))) return 3;
    puts("r800-wear51-transition: tmpfs-dev=ready");
    if (!read_equals("/sys/fs/selinux/enforce","1") || load_policy() ||
        !read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:kernel:s0")) return 4;
    if (label(TARGET,"u:object_r:init_exec:s0")) return 5;
    char *const args[]={TARGET,"--diagnostic-second-stage",NULL};
    char *const env[]={NULL};
    execve(TARGET,args,env);
    return 6;
}
