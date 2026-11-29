/* SPDX-License-Identifier: GPL-2.0-only
 * Generic QEMU only: run one original AndroidRuntime Java tool.
 * No Zygote, physical devices, service manager, networking or disk mounts.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "launch.h"

struct binder_version { int32_t protocol_version; };
#define BINDER_VERSION _IOWR('b', 9, struct binder_version)

static int setup(void)
{
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID|MS_NOEXEC, NULL) ||
        mount("proc", "/proc", "proc", MS_NOSUID|MS_NODEV|MS_NOEXEC, NULL) ||
        mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC, NULL))
        return -1;
    if (mkdir("/tmp",0700) && errno!=EEXIST)
        return -1;
    if (mkdir("/dev/socket",0755) && errno!=EEXIST)
        return -1;
    int fd=open("/dev/__properties__",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0444);
    if (fd<0 || close(fd) ||
        mount("/data/galwear-version-property-area","/dev/__properties__",NULL,MS_BIND,NULL) ||
        mount(NULL,"/dev/__properties__",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL))
        return -1;
    struct stat st;
    if (stat("/dev/__properties__",&st) || !S_ISREG(st.st_mode) ||
        st.st_uid!=0 || st.st_gid!=0 || st.st_size!=128*1024 || (st.st_mode&0222))
        return -1;
    fd=open("/dev/binder",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    struct binder_version v={-1};
    if (fd<0 || fstat(fd,&st) || !S_ISCHR(st.st_mode) ||
        ioctl(fd,BINDER_VERSION,&v) || v.protocol_version!=8 || close(fd))
        return -1;
    return 0;
}

int main(void)
{
    if (getpid()!=1 || setvbuf(stdout,NULL,_IONBF,0))
        return 1;
    puts("r800-readonly-init: NON-RELEASE smoke image; no eMMC mount, no Wear OS handover");
    if (setup()) {
        perror("r800-wear51-system: setup");
        return 2;
    }
    puts("r800-wear51-system: guest binder=8 property=readonly setup=PASS");
    struct rlimit core={0,0};
    if (setrlimit(RLIMIT_CORE,&core))
        return 3;
    puts("r800-wear51-system: original app_process32 begin");
    pid_t pid=fork();
    if (pid==0) {
        char *const env[]={
            "ANDROID_ROOT=/system","ANDROID_ART_ROOT=/apex/com.android.art",
            "ANDROID_RUNTIME_ROOT=/apex/com.android.runtime","ANDROID_I18N_ROOT=/apex/com.android.i18n",
            "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata","ANDROID_DATA=/data",
            "ANDROID_LOG_TAGS=*:v","TMPDIR=/tmp",GALWEAR_BOOTCLASSPATH,NULL};
        execve(GALWEAR_ARGV[0],GALWEAR_ARGV,env);
        perror("r800-wear51-system: exec");
        _exit(127);
    }
    int status;
    if (pid<0 || waitpid(pid,&status,0)!=pid)
        return 4;
    if (WIFEXITED(status))
        printf("r800-wear51-system: child exit=%d\n",WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        printf("r800-wear51-system: child signal=%d\n",WTERMSIG(status));
    else
        return 5;
    const struct timespec delay={5,0};
    for (unsigned int seq=0;;) {
        if (!nanosleep(&delay,NULL) && seq!=0xffffffffU)
            printf("r800-readonly-init: heartbeat %08x\n",++seq);
    }
}
