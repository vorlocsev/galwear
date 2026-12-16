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
#include <sys/mman.h>
#include <sys/ioctl.h>
#ifdef GALWEAR_WEAR51_APEXD_DM_RESTORE
#include <linux/dm-ioctl.h>
#endif
#include <sys/timerfd.h>
#include <poll.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/statvfs.h>
#include <errno.h>
#include <grp.h>
#include <signal.h>
#include <sys/resource.h>
#if defined(GALWEAR_WEAR51_DISK_POLICY) || defined(GALWEAR_WEAR51_PROPERTY_DISK) || defined(GALWEAR_WEAR51_INIT_DISK_POLICY)
#include "virt-block-uapi.h"
#endif
#ifdef GALWEAR_WEAR51_DISK_POLICY
#include "binder-userspace-uapi.h"
#if !defined(GALWEAR_WEAR51_DEV_ROOT_LABEL) || !defined(GALWEAR_WEAR51_UEVENTD_BINDER) || !defined(GALWEAR_WEAR51_SM_PREREQUISITES)
#error "Disk policy comparison requires the verified Binder prerequisites"
#endif
#endif
#include <sys/xattr.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(GALWEAR_WEAR51_DISK_POLICY) || defined(GALWEAR_WEAR51_PROPERTY_DISK) || defined(GALWEAR_WEAR51_INIT_DISK_POLICY)
#define TARGET "/galwear-diagnostic-init"
#else
#define TARGET "/system/bin/init"
#endif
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

#ifdef GALWEAR_WEAR51_SM_PREREQUISITES
/* SELinux status ABI v1, read-only snapshot with sequence validation.
 * This is a kernel interface check, not libselinux or ServiceManager. */
static int status_page(void)
{
    int fd = open("/sys/fs/selinux/status", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 1;
    long page = sysconf(_SC_PAGESIZE);
    if (page < 20 || page > 65536) { close(fd); return 1; }
    volatile uint32_t *s = mmap(NULL, (size_t)page, PROT_READ, MAP_SHARED, fd, 0);
    if (s == MAP_FAILED) { close(fd); return 1; }
    int ok = 0;
    for (unsigned i=0; i<100; ++i) {
        uint32_t seq = s[1];
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t version=s[0], enforce=s[2], unknown=s[4];
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (!(seq&1) && seq==s[1] && version==1 && enforce==1 && unknown<=1) {
            ok=1;
            break;
        }
    }
    int rc=munmap((void *)s,(size_t)page);
    return close(fd) || rc || !ok;
}

static int find_binder_minor(void)
{
    FILE *f=fopen("/proc/misc","re");
    if (!f) return -1;
    char line[128],name[64],extra[2];
    unsigned minor_number=0,count=0;
    while (fgets(line,sizeof(line),f)) {
        unsigned n;
        if (sscanf(line,"%u %63s %1s",&n,name,extra)==2 && !strcmp(name,"binder")) {
            minor_number=n;
            ++count;
        }
    }
    int bad=ferror(f);
    if (fclose(f) || bad || count!=1 || minor_number>255) return -1;
    return (int)minor_number;
}

#ifndef GALWEAR_WEAR51_UEVENTD_BINDER
static int prepare_binder(void)
{
    int n=find_binder_minor();
    return n<0 || mknod("/dev/binder",S_IFCHR|0666,makedev(10,n)) ||
           chmod("/dev/binder",0666);
}
#else
/* Diagnostic reproduction of Android's explicitly labeled ueventd child.
 * Both exec and fscreate are checked by the unchanged enforcing policy. */
static int write_context(const char *path,const char *context)
{
    int fd=open(path,O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return 1;
    size_t len=strlen(context)+1;
    ssize_t n=write(fd,context,len);
    return close(fd) || n!=(ssize_t)len;
}

static int ueventd_create(const char *arg)
{
#if defined(GALWEAR_WEAR51_DISK_POLICY) || defined(GALWEAR_WEAR51_PROPERTY_DISK) || defined(GALWEAR_WEAR51_INIT_DISK_POLICY)
    if (!strcmp(arg,"null") || !strcmp(arg,"urandom")) {
        int random=!strcmp(arg,"urandom");
        const char *path=random?"/dev/urandom":"/dev/null";
        const char *context=random?"u:object_r:random_device:s0":"u:object_r:null_device:s0";
        unsigned minor_number=random?9:3;
        size_t context_size=strlen(context)+1;
        if (getppid()!=1 || !read_equals("/proc/self/attr/current","u:r:ueventd:s0") ||
            !read_equals("/sys/fs/selinux/enforce","1")) return 31;
        if (write_context("/proc/self/attr/fscreate",context)) return 32;
        umask(0);
        if (mknod(path,S_IFCHR|0666,makedev(1,minor_number))) return 33;
        char actual[128];
        struct stat st;
        ssize_t len=lgetxattr(path,"security.selinux",actual,sizeof(actual));
        if (len!=(ssize_t)context_size || memcmp(actual,context,context_size) ||
            lstat(path,&st) || !S_ISCHR(st.st_mode) ||
            major(st.st_rdev)!=1 || minor(st.st_rdev)!=minor_number ||
            (st.st_mode&07777)!=0666) return 34;
        return 0;
    }
#endif
    char *end=NULL;
    long n=strtol(arg,&end,10);
    if (getppid()!=1 || !*arg || *end || n<0 || n>255 ||
        !read_equals("/proc/self/attr/current","u:r:ueventd:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 31;
    const char context[]="u:object_r:binder_device:s0";
    if (write_context("/proc/self/attr/fscreate",context)) return 32;
    umask(0);
    if (mknod("/dev/binder",S_IFCHR|0666,makedev(10,n))) return 33;
    char actual[128];
    struct stat st;
    ssize_t len=lgetxattr("/dev/binder","security.selinux",actual,sizeof(actual));
    if (len!=(ssize_t)sizeof(context) || memcmp(actual,context,sizeof(context)) ||
        lstat("/dev/binder",&st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev)!=10 || minor(st.st_rdev)!=(unsigned)n ||
        (st.st_mode&0777)!=0666) return 34;
    return 0;
}

static int launch_ueventd(const char *minor_arg)
{
    pid_t pid=fork();
    if (pid<0) return 40;
    if (!pid) {
        if (write_context("/proc/self/attr/exec","u:r:ueventd:s0")) _exit(41);
        char *const args[]={TARGET,"--diagnostic-ueventd",(char *)minor_arg,NULL};
        char *const env[]={NULL};
        execve(TARGET,args,env);
        _exit(42);
    }
    int status;
    if (waitpid(pid,&status,0)!=pid || !WIFEXITED(status)) return 43;
    return WEXITSTATUS(status);
}
#endif

static int binder_version(void)
{
    struct stat st;
#ifndef GALWEAR_WEAR51_UEVENTD_BINDER
    if (label("/dev/binder","u:object_r:binder_device:s0")) return 1;
#endif
    if (lstat("/dev/binder",&st) || !S_ISCHR(st.st_mode) || major(st.st_rdev)!=10)
        return 1;
    int fd=open("/dev/binder",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 2;
    int32_t version=-1;
    int rc=ioctl(fd,_IOWR('b',9,int32_t),&version);
    return close(fd) || rc || version!=8 ? 3 : 0;
}
#endif

#ifdef GALWEAR_WEAR51_DISK_POLICY
#define DISK_ROOT "/mnt/sm_payload"
#define DIAG_ROOT "/mnt/sm_diag"
#define SM_DIAGNOSTIC DIAG_ROOT "/servicemanager"
#define SHELL_DIAGNOSTIC DIAG_ROOT "/shell"
#define SERVICE_CONTEXTS "/system/etc/selinux/plat_service_contexts"
#define STOCK_SM "/system/bin/servicemanager"
#define STOCK_INTERP "/system/bin/bootstrap/linker"
#define SERVICE_CONTEXT_LABEL "u:object_r:service_contexts_file:s0"
#define LABEL_LIMIT 16384
static char manifest[LABEL_LIMIT];

static int mount_private_disk(const char *serial,const char *target,int executable,int nosuid,char *slot)
{
    char dev[]="vda",sys[64],node[32];
    unsigned count=0;
    for (char ch='a';ch<='b';++ch) {
        dev[2]=ch;
        snprintf(sys,sizeof(sys),"/sys/block/%s/serial",dev);
        if (read_equals(sys,serial)) { *slot=ch; ++count; }
    }
    if (count!=1) return 2;
    dev[2]=*slot;
    snprintf(node,sizeof(node),"/dev/%s",dev);
    int fd=open(node,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    int ro=0;
    if (fd<0 || fstat(fd,&st) || !S_ISBLK(st.st_mode) ||
        ioctl(fd,GALWEAR_BLKROGET,&ro) || ro!=1 || close(fd)) return 3;
    unsigned long flags=MS_RDONLY|MS_NODEV;
    unsigned long expected=ST_RDONLY|ST_NODEV;
    if (nosuid) { flags|=MS_NOSUID; expected|=ST_NOSUID; }
    if (!executable) { flags|=MS_NOEXEC; expected|=ST_NOEXEC; }
    if (mkdir(target,0755) || mount(node,target,"ext4",flags,"noload")) return 4;
    struct statfs fs;
    struct statvfs vfs;
    if (statfs(target,&fs) || (unsigned long)fs.f_type!=0xef53UL ||
        statvfs(target,&vfs) ||
        (vfs.f_flag&(ST_RDONLY|ST_NOSUID|ST_NODEV|ST_NOEXEC))!=expected) return 5;
    return 0;
}

static int canonical_exec_layout(void)
{
    /* The backing donor mount stays noexec/nosuid. Only the canonical
     * verified system/APEX views get executable mappings in this VM. */
    if (mkdir("/apex",0755) || mkdir("/linkerconfig",0755) ||
        mount(DISK_ROOT "/apex","/apex",NULL,MS_BIND,NULL) ||
        mount(DISK_ROOT "/linkerconfig","/linkerconfig",NULL,MS_BIND,NULL) ||
        mount(NULL,"/system",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NODEV,NULL) ||
        mount(NULL,"/apex",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NODEV,NULL)) return 1;
    const char *paths[]={"/system","/apex","/linkerconfig",DISK_ROOT};
    const unsigned long all=ST_RDONLY|ST_NOSUID|ST_NODEV|ST_NOEXEC;
    for (unsigned i=0;i<4;++i) {
        struct statvfs vfs;
        if (statvfs(paths[i],&vfs) || (vfs.f_flag&all)!=(i<2?(ST_RDONLY|ST_NODEV):all)) return 2;
    }
    const char *files[]={STOCK_SM,STOCK_INTERP,"/apex/com.android.runtime/lib/bionic/libc.so","/linkerconfig/ld.config.txt"};
    for (unsigned i=0;i<4;++i) {
        struct stat a,b;
        char path[256];
        int n=snprintf(path,sizeof(path),"%s%s",DISK_ROOT,files[i]);
        if (n<0 || n>=(int)sizeof(path) || lstat(path,&a) || lstat(files[i],&b) ||
            !S_ISREG(b.st_mode) || a.st_dev!=b.st_dev || a.st_ino!=b.st_ino ||
            b.st_uid!=0 || b.st_gid!=0 || (b.st_mode&07000)) return 3;
    }
    puts("r800-sm-exec-layout: PASS system-apex=ro-exec-nodev linkerconfig=ro-noexec donor-view=ro-noexec");
    return 0;
}

static int disk_prepare(void)
{
    if (mount("devtmpfs","/dev","devtmpfs",MS_NOSUID|MS_NOEXEC,NULL) ||
        mkdir("/mnt",0755)) return 1;
    /* The original donor disk is always noexec and nosuid. Only the
     * isolated, synthetic diagnostic inode may be used for the comparison.
     * The mode is fixed in the host-verified initramfs before policy load. */
    int nosuid,stock=0;
    if (read_equals("/galwear-sm-mount-mode","nosuid-control")) nosuid=1;
    else if (read_equals("/galwear-sm-mount-mode","diagnostic-transition")) nosuid=0;
    else if (read_equals("/galwear-sm-mount-mode","original-service") ||
             read_equals("/galwear-sm-mount-mode","original-service-kmsg") ||
             read_equals("/galwear-sm-mount-mode","original-service-null") ||
             read_equals("/galwear-sm-mount-mode","original-service-urandom")) { nosuid=0; stock=1; }
    else return 9;
    char payload=0,diagnostic=0;
    int rc=mount_private_disk("galwear-sm_payload",DISK_ROOT,0,1,&payload);
    if (rc) return rc;
    rc=mount_private_disk("galwear-sm_diag",DIAG_ROOT,1,nosuid,&diagnostic);
    if (rc || payload==diagnostic || umount("/dev")) return 10+rc;
    printf("r800-sm-diag-disk: payload=vd%c diagnostic=vd%c ro=1 nosuid=%d nodev=1 exec=1\n",payload,diagnostic,nosuid);
    /* Preserve the diagnostic init inode in RAM, then expose the same
     * verified donor system subtree at its normal Android mount path.
     * This is a read-only bind mount; no donor executable can run. */
    if (rename("/system/bin/init",TARGET) ||
        mount(DISK_ROOT "/system","/system",NULL,MS_BIND,NULL)) return 16;
    struct stat a,b,st;
    struct statvfs vfs;
    const unsigned long flags=ST_RDONLY|ST_NOSUID|ST_NODEV|ST_NOEXEC;
    if (stat(DISK_ROOT SERVICE_CONTEXTS,&a) || stat(SERVICE_CONTEXTS,&b) ||
        a.st_dev!=b.st_dev || a.st_ino!=b.st_ino ||
        statvfs("/system",&vfs) || (vfs.f_flag&flags)!=flags) return 17;
    puts("r800-sm-canonical: system=PASS same-inode=1 ro=1 nosuid=1 nodev=1 noexec=1");
    if (stock && canonical_exec_layout()) return 18;
    int fd;
    fd=open("/galwear-sm-labels.list",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) ||
        st.st_size<=0 || st.st_size>=LABEL_LIMIT) return 6;
    size_t size=(size_t)st.st_size,off=0;
    while (off<size) {
        ssize_t n=read(fd,manifest+off,size-off);
        if (n<=0) return 6;
        off+=(size_t)n;
    }
    if (close(fd) || memchr(manifest,0,size) || manifest[size-1]!='\n') return 6;
    manifest[size]=0;
    puts("r800-sm-policy-disk: mount=PASS block-ro=1 ext4-ro=1 noexec=1");
    return 0;
}

static int verify_disk_labels(int fd,char *list)
{
    char *save=NULL;
    unsigned count=0, denied=0;
    for (char *line=strtok_r(list,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
        char path[160],expected[96],extra,actual[128],message[256],target[192];
        if (sscanf(line,"%159s %95s %c",path,expected,&extra)!=2 ||
            path[0]!='/' || strstr(path,"..") || count+denied>=128) return 1;
        int n=snprintf(target,sizeof(target),"%s%s",DISK_ROOT,path);
        if (n<0 || n>=(int)sizeof(target)) return 1;
        ssize_t got=lgetxattr(target,"security.selinux",actual,sizeof(actual));
        if (got<0 && errno==EACCES && !strcmp(path,SERVICE_CONTEXTS) &&
            !strcmp(expected,SERVICE_CONTEXT_LABEL) && !denied) {
            ++denied;
            continue;
        }
        if (got<=0 || got>=(ssize_t)sizeof(actual)) {
            snprintf(message,sizeof(message),"r800-sm-policy-disk: FAIL path=%s errno=%d",path,errno);
            emit(fd,message);
            return 2;
        }
        if (actual[got-1]=='\0') --got;
        actual[got]='\0';
        if (strcmp(actual,expected)) {
            snprintf(message,sizeof(message),"r800-sm-policy-disk: FAIL path=%s label-mismatch",path);
            emit(fd,message);
            return 3;
        }
        ++count;
    }
    char end[160];
    snprintf(end,sizeof(end),"r800-sm-policy-disk: checked=%u denied=%u domain=init enforcing=1",count,denied);
    return !count || denied!=1 || !read_equals("/sys/fs/selinux/enforce","1") ||
           !read_equals("/proc/self/attr/current","u:r:init:s0") || emit(fd,end);
}

/* Prelabeled diagnostic AArch64 executable on a separate read-only disk,
 * not original ServiceManager. No context-manager registration or service RPC. */
static unsigned probe_service_context(const char *target)
{
    char actual[128];
    unsigned flags=0;
    ssize_t n=lgetxattr(target,"security.selinux",actual,sizeof(actual));
    if (n>0 && n<(ssize_t)sizeof(actual)) {
        if (actual[n-1]=='\0') --n;
        actual[n]=0;
        if (!strcmp(actual,SERVICE_CONTEXT_LABEL)) flags|=1;
    }
    int fd=open(target,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd>=0) {
        char byte;
        n=read(fd,&byte,1);
        if (!close(fd) && n==1) flags|=2;
    }
    return flags;
}

static int sm_diagnostic(void)
{
    if (getppid()!=1 || getuid()!=1000 || getgid()!=1000 ||
        !read_equals("/proc/self/attr/current","u:r:servicemanager:s0")) return 51;
    /* Exit code is a bounded diagnostic bitmask, not a service startup
     * success indicator. Independent observations are not short-circuited. */
    unsigned mask=1;
    if (!status_page()) mask|=2;
    unsigned alternate=probe_service_context(DISK_ROOT SERVICE_CONTEXTS);
    unsigned canonical=probe_service_context(SERVICE_CONTEXTS);
    if (alternate&1) mask|=4;
    if (canonical&1) mask|=8;
    if (canonical&2) mask|=16;
    if (!binder_version()) mask|=32;
    if (alternate&2) mask|=64;
    return (int)(128U+mask);
}

enum { MAP_BYTES=65536, PING_CODE=0x5f504e47, INTERFACE_CODE=0x5f4e5446 };
_Static_assert(sizeof(struct binder_transaction_data)==64,"Binder v8 ABI");
_Static_assert(sizeof(struct binder_write_read)==48,"Binder v8 ABI");

/* INTERFACE_TRANSACTION returns a UTF-16 Parcel string, not an empty
 * PING reply. Validate the complete bounded buffer before reading it. */
static int sm_interface_reply(const struct binder_transaction_data *tx,const void *map)
{
    static const char descriptor[]="android.os.IServiceManager";
    const size_t count=sizeof(descriptor)-1;
    const size_t bytes=(4+2*sizeof(descriptor)+3)&~(size_t)3;
    uintptr_t start=(uintptr_t)map,ptr=(uintptr_t)tx->data.ptr.buffer;
    if (tx->data_size!=bytes || tx->offsets_size || ptr<start ||
        ptr-start>MAP_BYTES-bytes) return 0;
    const unsigned char *raw=(const unsigned char *)ptr;
    int32_t length;
    memcpy(&length,raw,sizeof(length));
    if (length!=(int32_t)count) return 0;
    for (size_t i=0;i<sizeof(descriptor);++i) {
        uint16_t unit;
        memcpy(&unit,raw+4+2*i,sizeof(unit));
        if (unit!=(unsigned char)descriptor[i]) return 0;
    }
    return 1;
}

/* Native AIDL String[] reply: exception status, vector length, UTF-16
 * strings. The isolated stock manager should expose only its own name.
 * A zero-priority request must return a distinct empty vector. */
static int sm_list_reply(const struct binder_transaction_data *tx,const void *map,uint32_t priority)
{
    static const char name[]="manager";
    size_t bytes=priority?8+4+2*sizeof(name):8;
    uintptr_t start=(uintptr_t)map,ptr=(uintptr_t)tx->data.ptr.buffer;
    if (tx->data_size!=bytes || tx->offsets_size || ptr<start ||
        ptr-start>MAP_BYTES-bytes) return 0;
    const unsigned char *raw=(const unsigned char *)ptr;
    int32_t status,count,length;
    memcpy(&status,raw,4);
    memcpy(&count,raw+4,4);
    if (status || count!=(priority?1:0)) return 0;
    if (!priority) return 1;
    memcpy(&length,raw+8,4);
    if (length!=(int32_t)sizeof(name)-1) return 0;
    for (size_t i=0;i<sizeof(name);++i) {
        uint16_t unit;
        memcpy(&unit,raw+12+2*i,2);
        if (unit!=(unsigned char)name[i]) return 0;
    }
    return 1;
}

/* Decode only direct Service union variants: binder or ServiceWithMetadata.
 * Reject accessor objects, malformed metadata, invalid object offsets and
 * non-null local pointers. Keep the reply buffer alive until the fd closes. */
static int sm_lookup_reply(const struct binder_transaction_data *tx,const void *map,
                           int missing,uint32_t *handle)
{
    uintptr_t start=(uintptr_t)map,ptr=(uintptr_t)tx->data.ptr.buffer;
    size_t size=tx->data_size;
    /* Bounded, stage-specific failures 10..19; success is zero. */
    if (size>64 || size<40 || ptr<start || ptr-start>MAP_BYTES-size) return 10;
    const unsigned char *raw=(const unsigned char *)ptr;
    int32_t status,present,tag;
    memcpy(&status,raw,4);
    memcpy(&present,raw+4,4);
    memcpy(&tag,raw+8,4);
    /* C++ Parcel::writeParcelable writes a non-null presence marker
     * before the Service union's discriminator. */
    if (status) return 11;
    if (present!=1 || tag!=0) return 12;
    size_t offset=12;
    if (size==48 || size==52) {
        size_t prefix=size==52?16:12;
        int32_t parcel_size,lazy;
        if (size==52) {
            int32_t inner_present;
            memcpy(&inner_present,raw+12,4);
            if (inner_present!=1) return 13;
        }
        memcpy(&parcel_size,raw+prefix,4);
        memcpy(&lazy,raw+size-4,4);
        if (parcel_size!=(int32_t)(size-prefix) || lazy!=0) return 14;
        offset=prefix+4;
    } else if (size!=40) return 13;
    struct flat_binder_object obj;
    _Static_assert(sizeof(obj)==24,"Binder flat object ABI");
    memcpy(&obj,raw+offset,sizeof(obj));
    if (tx->offsets_size==sizeof(binder_size_t)) {
        uintptr_t offsets=(uintptr_t)tx->data.ptr.offsets;
        binder_size_t actual;
        if (offsets<start || offsets-start>MAP_BYTES-sizeof(actual)) return 15;
        memcpy(&actual,(const void *)offsets,sizeof(actual));
        if (actual!=offset) return 15;
    } else if (tx->offsets_size || !missing) return 15;
    if (missing)
        return obj.hdr.type==BINDER_TYPE_BINDER && !obj.binder && !obj.cookie ? 0 : 16;
    if (obj.hdr.type!=BINDER_TYPE_HANDLE || obj.cookie || obj.binder!=(binder_uintptr_t)obj.handle)
        return 16;
    *handle=obj.handle;
    return 0;
}

/* Return only independently observed kernel outcomes. Never register or
 * imitate a context manager. A bounded parent watchdog handles blocking. */
static int sm_binder_exchange(int shell,uint32_t code,uint32_t priority,
                              int shared_fd,void *shared_map,uint32_t target,
                              const char *name,int missing,uint32_t *handle)
{
    uid_t uid=shell?2000:1000;
    const char *domain=shell?"u:r:shell:s0":"u:r:servicemanager:s0";
    if (getppid()!=1 || getuid()!=uid || getgid()!=uid ||
        !read_equals("/proc/self/attr/current",domain) ||
        (!shell && !read_equals("/sys/fs/selinux/enforce","1"))) return 3;
    int fd=shared_fd;
    void *map=shared_map;
    if (fd<0) {
        fd=open("/dev/binder",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
        struct binder_version v={-1};
        if(fd<0) return 3;
        if(ioctl(fd,BINDER_VERSION,&v) || v.protocol_version!=8) { close(fd); return 3; }
        map=mmap(NULL,MAP_BYTES,PROT_READ,MAP_PRIVATE,fd,0);
        if(map==MAP_FAILED) { close(fd); return 3; }
    }
    struct binder_transaction_data tx={.target.handle=target,.code=code};
    /* AOSP Parcel token: strict mode, unset work source, SYST, String16.
     * Only one scalar argument is supplied; neither candidate ordinal
     * has enough data or object offsets to register a service/callback. */
    unsigned char parcel[128]={0};
    int list=code==4 || code==5;
    if (list || name) {
        static const char descriptor[]="android.os.IServiceManager";
        uint32_t header[]={0x80000000U,0xffffffffU,0x53595354U,sizeof(descriptor)-1};
        memcpy(parcel,header,sizeof(header));
        for (size_t i=0;i<sizeof(descriptor);++i) {
            uint16_t unit=(unsigned char)descriptor[i];
            memcpy(parcel+sizeof(header)+2*i,&unit,2);
        }
        size_t end=(sizeof(header)+2*sizeof(descriptor)+3)&~(size_t)3;
        if (name) {
            size_t len=strlen(name);
            uint32_t count=(uint32_t)len;
            if (len>20 || end+4+2*(len+1)>sizeof(parcel)) goto invalid;
            memcpy(parcel+end,&count,4);
            end+=4;
            for (size_t i=0;i<len;++i) {
                uint16_t unit=(unsigned char)name[i];
                memcpy(parcel+end+2*i,&unit,2);
            }
            end=(end+2*(len+1)+3)&~(size_t)3;
        } else {
            memcpy(parcel+end,&priority,4);
            end+=4;
        }
        tx.data_size=end;
        tx.data.ptr.buffer=(uintptr_t)parcel;
    }
    uint32_t cmd=BC_TRANSACTION;
    unsigned char data[4+sizeof(tx)];
    memcpy(data,&cmd,4);
    memcpy(data+4,&tx,sizeof(tx));
    struct binder_write_read wr={.write_size=sizeof(data),.write_buffer=(uintptr_t)data};
    int result=3;
    if(ioctl(fd,BINDER_WRITE_READ,&wr) || wr.write_consumed!=sizeof(data))
        goto done;
    for(unsigned int i=0;i<32;i++){
        unsigned char buf[512];
        wr=(struct binder_write_read){.read_size=sizeof(buf),.read_buffer=(uintptr_t)buf};
        if(ioctl(fd,BINDER_WRITE_READ,&wr)||!wr.read_consumed||wr.read_consumed>sizeof(buf))
            goto done;
        for(size_t p=0;p<wr.read_consumed;){
            if(wr.read_consumed-p<4)
                goto done;
            memcpy(&cmd,buf+p,4);
            p+=4;
            if(cmd==BR_NOOP||cmd==BR_TRANSACTION_COMPLETE||cmd==BR_OK)
                continue;
            if(cmd==BR_FAILED_REPLY){
                result=4;
                goto done;
            }
            if(cmd==BR_DEAD_REPLY){
                result=1;
                goto done;
            }
            if(cmd==BR_REPLY && wr.read_consumed-p>=sizeof(tx)){
                memcpy(&tx,buf+p,sizeof(tx));
                /* Closing the fd releases outstanding buffers. */
                if (tx.flags&(TF_STATUS_CODE|TF_ONE_WAY)) {
                    if (name) result=17;
                } else if (name) {
                    result=sm_lookup_reply(&tx,map,missing,handle);
                } else if (list ? sm_list_reply(&tx,map,priority) :
                           code==INTERFACE_CODE ? sm_interface_reply(&tx,map) :
                           tx.data_size==0 && tx.offsets_size==0) {
                    result=0;
                }
                goto done;
            }
            goto done;
        }
    }
done:
    if (shared_fd<0) { munmap(map,MAP_BYTES); close(fd); }
    return result;
invalid:
    if (shared_fd<0) { munmap(map,MAP_BYTES); close(fd); }
    return 3;
}

static int sm_ping_diagnostic(int shell)
{
    return sm_binder_exchange(shell,shell==2?INTERFACE_CODE:PING_CODE,0,-1,NULL,0,NULL,0,NULL);
}

static int sm_list_diagnostic(void)
{
    /* Android 15 AIDL revisions differ by getService2 insertion. Require
     * both all-priority and zero-priority replies from the same ordinal. */
    for (uint32_t code=4;code<=5;++code) {
        int result=sm_binder_exchange(1,code,15,-1,NULL,0,NULL,0,NULL);
        if (result==1) return 1;
        if (!result && !sm_binder_exchange(1,code,0,-1,NULL,0,NULL,0,NULL))
            return code==4?0:5;
    }
    return 3;
}

static int sm_lookup_diagnostic(void)
{
    if (getppid()!=1 || getuid()!=2000 || getgid()!=2000 ||
        !read_equals("/proc/self/attr/current","u:r:shell:s0")) return 3;
    int fd=open("/dev/binder",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return 3;
    struct binder_version v={-1};
    if (ioctl(fd,BINDER_VERSION,&v) || v.protocol_version!=8) { close(fd); return 3; }
    void *map=mmap(NULL,MAP_BYTES,PROT_READ,MAP_PRIVATE,fd,0);
    if (map==MAP_FAILED) { close(fd); return 3; }
    uint32_t handle=0;
    /* Observed listServices ordinal 5 selects the Android 15 ABI.
     * "activity" is absent from the isolated manager's verified list.
     * Do not substitute getService, which may request a service start. */
    int result=sm_binder_exchange(1,3,0,fd,map,0,"activity",1,&handle);
    if (!result) {
        result=sm_binder_exchange(1,3,0,fd,map,0,"manager",0,&handle);
        if (result) {
            result=result>=10 && result<=17 ? result+10 : 28;
        } else {
            result=sm_binder_exchange(1,INTERFACE_CODE,0,fd,map,handle,NULL,0,NULL);
            if (result) result=30;
            else if (sm_binder_exchange(1,PING_CODE,0,fd,map,handle,NULL,0,NULL))
                result=31;
        }
    }
    munmap(map,MAP_BYTES);
    close(fd);
    return result;
}

static int launch_sm_diagnostic(int kmsg_probe);

static int ping_marker(int logfd,const char *phase)
{
    int code=launch_sm_diagnostic(5);
    char msg[100];
    snprintf(msg,sizeof(msg),"r800-sm-binder-ping: %s=%d",phase,code);
    if (emit(logfd,msg)) return 1;
    if (read_equals("/galwear-sm-shell-client","enabled")) {
        int result=launch_sm_diagnostic(6);
        snprintf(msg,sizeof(msg),"r800-sm-shell-ping: %s=%d",phase,result);
        if (emit(logfd,msg)) return 1;
        result=launch_sm_diagnostic(7);
        snprintf(msg,sizeof(msg),"r800-sm-shell-interface: %s=%d",phase,result);
        if (emit(logfd,msg)) return 1;
        result=launch_sm_diagnostic(8);
        snprintf(msg,sizeof(msg),"r800-sm-shell-list: %s=%d",phase,result);
        if (emit(logfd,msg)) return 1;
        result=launch_sm_diagnostic(9);
        snprintf(msg,sizeof(msg),"r800-sm-shell-lookup: %s=%d",phase,result);
        if (emit(logfd,msg)) return 1;
    }
    return 0;
}

static int observe_stock_sm(int logfd,int null_mode,int ping_mode)
{
    struct stat expected,actual;
    if (lstat(STOCK_SM,&expected) || !S_ISREG(expected.st_mode) ||
        expected.st_uid!=0 || expected.st_gid!=0 || (expected.st_mode&07777)!=0555)
        return emit(logfd,"r800-sm-original: preflight=FAIL");
    if (ping_mode && ping_marker(logfd,"before")) return 1;
    struct rlimit core={0,0};
    pid_t pid=fork();
    if (pid<0) return emit(logfd,"r800-sm-original: fork=FAIL");
    if (!pid) {
        const gid_t groups[]={1000,3009};
        if (setrlimit(RLIMIT_CORE,&core)) _exit(70);
        if (setgroups(2,groups)) _exit(72);
        if (setgid(1000)) _exit(73);
        if (setuid(1000)) _exit(74);
        if (null_mode) {
            int fd=open("/dev/null",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
            struct stat st;
            if (fd<0 || fstat(fd,&st) || !S_ISCHR(st.st_mode) ||
                major(st.st_rdev)!=1 || minor(st.st_rdev)!=3) _exit(79);
            for (int i=0;i<3;++i)
                if (dup2(fd,i)<0 || fcntl(i,F_SETFD,0)<0) _exit(85);
            if (fd>2 && close(fd)) _exit(85);
        }
        char *const args[]={STOCK_SM,NULL};
        char *const env[]={"ANDROID_ROOT=/system","ANDROID_DATA=/data",
            "ANDROID_RUNTIME_ROOT=/apex/com.android.runtime","ANDROID_LOG_TAGS=*:v",NULL};
        execve(STOCK_SM,args,env);
        switch (errno) {
        case EACCES: _exit(75);
        case ENOENT: _exit(76);
        case ENOEXEC: _exit(77);
        case EPERM: _exit(78);
        default: _exit(71);
        }
    }
    if (emit(logfd,"r800-sm-original: fork=PASS direct-pt-interp=1")) return 1;
    if (ping_mode) {
        char msg[100];
        snprintf(msg,sizeof(msg),"r800-sm-binder-pid: pid=%ld",(long)pid);
        if (emit(logfd,msg)) return 1;
    }
    const struct timespec delay={0,250000000};
    int status=0;
    for (unsigned i=0;i<16;++i) {
        nanosleep(&delay,NULL);
        pid_t r=waitpid(pid,&status,WNOHANG);
        if (r==pid) {
            char msg[100];
            if (WIFEXITED(status))
                snprintf(msg,sizeof(msg),"r800-sm-original: child=exit code=%d",WEXITSTATUS(status));
            else if (WIFSIGNALED(status))
                snprintf(msg,sizeof(msg),"r800-sm-original: child=signal code=%d",WTERMSIG(status));
            else return emit(logfd,"r800-sm-original: child=unknown");
            return emit(logfd,msg);
        }
        if (r<0) return emit(logfd,"r800-sm-original: wait=FAIL");
    }
    if (ping_mode && ping_marker(logfd,"during")) return 1;
    char proc[128],msg[160];
    snprintf(proc,sizeof(proc),"/proc/%ld/exe",(long)pid);
    int exact=!stat(proc,&actual) && actual.st_dev==expected.st_dev && actual.st_ino==expected.st_ino;
    snprintf(proc,sizeof(proc),"/proc/%ld/attr/current",(long)pid);
    int domain=read_equals(proc,"u:r:servicemanager:s0");
    snprintf(msg,sizeof(msg),"r800-sm-original: child=alive exe-inode=%d domain=%d",exact,domain);
    if (emit(logfd,msg)) return 1;
    if (kill(pid,SIGKILL)) return emit(logfd,"r800-sm-original: cleanup=FAIL");
    for (unsigned i=0;i<8;++i) {
        pid_t r=waitpid(pid,&status,WNOHANG);
        if (r==pid) {
            if (emit(logfd,"r800-sm-original: cleanup=PASS")) return 1;
            return ping_mode ? ping_marker(logfd,"after") : 0;
        }
        if (r<0) break;
        nanosleep(&delay,NULL);
    }
    return emit(logfd,"r800-sm-original: cleanup=FAIL");
}

static int sm_timerfd_diagnostic(void)
{
    if (getppid()!=1 || getuid()!=1000 || getgid()!=1000 ||
        !read_equals("/proc/self/attr/current","u:r:servicemanager:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 95;
    int fd=timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC|TFD_NONBLOCK);
    if (fd<0) return 96;
    const struct itimerspec timer={.it_value={0,1000000}};
    if (timerfd_settime(fd,0,&timer,NULL)) { close(fd); return 97; }
    struct pollfd watched={.fd=fd,.events=POLLIN};
    uint64_t expirations=0;
    int ready=poll(&watched,1,1000);
    ssize_t n=ready==1 && (watched.revents&POLLIN) ?
        read(fd,&expirations,sizeof(expirations)) : -1;
    return close(fd) || n!=(ssize_t)sizeof(expirations) || expirations!=1 ? 98 : 0;
}

static int sm_urandom_diagnostic(void)
{
    if (getppid()!=1 || getuid()!=1000 || getgid()!=1000 ||
        !read_equals("/proc/self/attr/current","u:r:servicemanager:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 90;
    char actual[128],bytes[40];
    const char expected[]="u:object_r:random_device:s0";
    struct stat st;
    ssize_t n=lgetxattr("/dev/urandom","security.selinux",actual,sizeof(actual));
    if (n!=(ssize_t)sizeof(expected) || memcmp(actual,expected,sizeof(expected)) ||
        lstat("/dev/urandom",&st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev)!=1 || minor(st.st_rdev)!=9 || (st.st_mode&07777)!=0666) return 91;
    int fd=open("/dev/urandom",O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 92;
    /* Actual kernel device; never synthesize, seed, or print random bytes. */
    n=read(fd,bytes,sizeof(bytes));
    return close(fd) || n!=(ssize_t)sizeof(bytes) ? 93 : 0;
}

static int sm_null_diagnostic(void)
{
    if (getppid()!=1 || getuid()!=1000 || getgid()!=1000 ||
        !read_equals("/proc/self/attr/current","u:r:servicemanager:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 86;
    int fd=open("/dev/null",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    char actual[128],byte='x';
    const char expected[]="u:object_r:null_device:s0";
    ssize_t n=lgetxattr("/dev/null","security.selinux",actual,sizeof(actual));
    if (fd<0 || fstat(fd,&st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev)!=1 || minor(st.st_rdev)!=3 ||
        (st.st_mode&07777)!=0666 || n!=(ssize_t)sizeof(expected) ||
        memcmp(actual,expected,sizeof(expected))) return 87;
    if (read(fd,&byte,1)!=0 || write(fd,&byte,1)!=1 || close(fd)) return 88;
    return 0;
}

static int sm_kmsg_diagnostic(void)
{
    if (getppid()!=1 || getuid()!=1000 || getgid()!=1000 ||
        !read_equals("/proc/self/attr/current","u:r:servicemanager:s0")) return 80;
    if (status_page()) return 81;
    struct stat st;
    if (lstat("/dev/kmsg",&st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev)!=1 || minor(st.st_rdev)!=11 ||
        st.st_uid!=0 || st.st_gid!=1000 || (st.st_mode&07777)!=0620) return 82;
    int fd=open("/dev/kmsg",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 83;
    int failed=emit(fd,"r800-sm-kmsg-child: write=PASS domain=servicemanager uid=1000");
    if (close(fd) || failed) return 84;
    return 0;
}

static int launch_sm_diagnostic(int kmsg_probe)
{
    char actual[128];
    struct stat st;
    int shell=kmsg_probe>=6 && kmsg_probe<=9;
    const char *expected=shell?"u:object_r:shell_exec:s0":"u:object_r:servicemanager_exec:s0";
    const char *path=shell?SHELL_DIAGNOSTIC:SM_DIAGNOSTIC;
    ssize_t n=lgetxattr(path,"security.selinux",actual,sizeof(actual));
    if (n>0 && actual[n-1]=='\0') --n;
    if (n!=(ssize_t)strlen(expected) || memcmp(actual,expected,strlen(expected)) ||
        lstat(path,&st) || !S_ISREG(st.st_mode) ||
        st.st_uid!=0 || st.st_gid!=0 || (st.st_mode&07777)!=0555) return 60;
    pid_t pid=fork();
    if (pid<0) return 61;
    if (!pid) {
        if (shell && (setgroups(0,NULL) || write_context("/proc/self/attr/exec","u:r:shell:s0"))) _exit(62);
        uid_t uid=shell?2000:1000;
        if (setgid(uid) || setuid(uid)) _exit(62);
        char *const args[]={(char *)path,shell?(kmsg_probe==9?"--diagnostic-shell-lookup":kmsg_probe==8?"--diagnostic-shell-list":kmsg_probe==7?"--diagnostic-shell-interface":"--diagnostic-shell-ping"):kmsg_probe==5?"--diagnostic-sm-ping":kmsg_probe==4?"--diagnostic-sm-timerfd":kmsg_probe==3?"--diagnostic-sm-urandom":kmsg_probe==2?"--diagnostic-sm-null":kmsg_probe==1?"--diagnostic-sm-kmsg":"--diagnostic-sm-domain",NULL};
        char *const env[]={NULL};
        execve(path,args,env);
        _exit(63);
    }
    int status;
    if (kmsg_probe==5 || shell) {
        const struct timespec pause={0,50000000};
        for (unsigned i=0;i<20;++i) {
            pid_t r=waitpid(pid,&status,WNOHANG);
            if (r==pid) return WIFEXITED(status)?WEXITSTATUS(status):64;
            if (r<0) return 64;
            nanosleep(&pause,NULL);
        }
        if (kill(pid,SIGKILL) || waitpid(pid,&status,0)!=pid) return 64;
        return 2;
    }
    if (waitpid(pid,&status,0)!=pid || !WIFEXITED(status)) return 64;
    return WEXITSTATUS(status);
}
#endif

#ifdef GALWEAR_WEAR51_PROPERTY_DISK
#define PROP_ROOT "/mnt/property_payload"
#define PROP_PROBE "/system/bin/property-area-probe"
#define PROP_WRITER "/system/bin/property-writer-entry"
#define PROP_INTERP "/apex/com.android.runtime/bin/linker"

/* PID1 verifies the platform before the original SELinux policy is loaded.
 * The shell-domain linkage-only probe need not read privileged kernel files. */
static ssize_t property_platform_read(const char *path,char *buf,size_t cap)
{
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    if (fd<0) return -1;
    ssize_t n=read(fd,buf,cap);
    if (close(fd) || n<=0 || (size_t)n>=cap) return -1;
    return n;
}

static int property_platform_verify(void)
{
    char buf[4096],*save=NULL;
    ssize_t n=property_platform_read("/proc/cmdline",buf,sizeof(buf));
    if (n<0 || memchr(buf,0,(size_t)n)) return 0;
    buf[n]=0;
    unsigned tokens=0;
    for (char *p=strtok_r(buf," \t\r\n",&save);p;p=strtok_r(NULL," \t\r\n",&save))
        if (!strcmp(p,"galwear.property_area=1")) ++tokens;
    if (tokens!=1) return 0;
    n=property_platform_read("/proc/device-tree/compatible",buf,sizeof(buf));
    if (n<0 || buf[n-1]!=0) return 0;
    unsigned matches=0;
    for (size_t off=0;off<(size_t)n;off+=strlen(buf+off)+1)
        if (!strcmp(buf+off,"linux,dummy-virt")) ++matches;
    return matches==1;
}

/* This early-device comparison is confined to the dynamic PID1 boot.
 * Set the original Android device types under the unchanged loaded policy. */
static int writer_early_devices(int loaded)
{
    static const char *paths[]={"/dev/null","/dev/urandom"};
    static const char *contexts[]={"u:object_r:null_device:s0",
        "u:object_r:random_device:s0"};
    static const unsigned minors[]={3,9};
    static const mode_t modes[]={0666,0666};
    for (unsigned i=0;i<2;++i) {
        struct stat st;
        int rc=loaded?label(paths[i],contexts[i]):
            (mknod(paths[i],S_IFCHR|modes[i],makedev(1,minors[i])) ||
             chmod(paths[i],modes[i]));
        if (rc || lstat(paths[i],&st) || !S_ISCHR(st.st_mode) ||
            major(st.st_rdev)!=1 || minor(st.st_rdev)!=minors[i] ||
            st.st_uid!=0 || st.st_gid!=0 || (st.st_mode&07777)!=modes[i]) {
            printf("r800-property-writer-devices: FAIL stage=%s index=%u errno=%d\n",
                   loaded?"label":"create",i,errno);
            return 1;
        }
    }
    if (!loaded) puts("r800-property-writer-devices: nodes=PASS null=1 urandom=1");
    return 0;
}

static int property_disk_prepare(void)
{
    if (!property_platform_verify()) return 8;
    puts("r800-property-platform: PASS cmdline=1 compatible=linux,dummy-virt");
    if ((!read_equals("/galwear-property-guest-mode","linkage") &&
         !read_equals("/galwear-property-guest-mode","writer-entry") &&
         !read_equals("/galwear-property-guest-mode","writer-area") &&
         !read_equals("/galwear-property-guest-mode","writer-lifecycle") &&
         !read_equals("/galwear-property-guest-mode","writer-wait") &&
         !read_equals("/galwear-property-guest-mode","writer-socket") &&
         !read_equals("/galwear-property-guest-mode","writer-protocol")) ||
        mount("devtmpfs","/dev","devtmpfs",MS_NOSUID|MS_NOEXEC,NULL) ||
        mkdir("/mnt",0755) || mkdir(PROP_ROOT,0755)) return 1;
    if (!read_equals("/sys/block/vda/serial","galwear-property")) return 2;
    struct stat st;
    if (!lstat("/dev/vdb",&st) || errno!=ENOENT) return 2;
    int fd=open("/dev/vda",O_RDONLY|O_NOFOLLOW|O_CLOEXEC),ro=0;
    if (fd<0 || fstat(fd,&st) || !S_ISBLK(st.st_mode) ||
        ioctl(fd,GALWEAR_BLKROGET,&ro) || ro!=1 || close(fd)) return 3;
    unsigned long backing=MS_RDONLY|MS_NODEV|MS_NOSUID|MS_NOEXEC;
    if (mount("/dev/vda",PROP_ROOT,"ext4",backing,"noload") || umount("/dev") ||
        rename("/system/bin/init",TARGET) || mkdir("/apex",0755) ||
        mkdir("/linkerconfig",0755)) return 4;
    const char *names[]={"/system","/apex","/linkerconfig"};
    for (unsigned j=0;j<3;++j) {
        char path[128];
        snprintf(path,sizeof(path),"%s%s",PROP_ROOT,names[j]);
        if (mount(path,names[j],NULL,MS_BIND,NULL) ||
            mount(NULL,names[j],NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NODEV|
                  (j==0?0:MS_NOSUID)|(j==2?MS_NOEXEC:0),NULL)) return 5;
    }
    const char *mounts[]={PROP_ROOT,"/system","/apex","/linkerconfig"};
    const unsigned long all=ST_RDONLY|ST_NODEV|ST_NOSUID|ST_NOEXEC;
    for (unsigned j=0;j<4;++j) {
        struct statvfs vfs;
        struct statfs fs;
        if (statfs(mounts[j],&fs) || (unsigned long)fs.f_type!=0xef53UL ||
            statvfs(mounts[j],&vfs) ||
            (vfs.f_flag&all)!=(j==0||j==3?all:j==1?all&~(ST_NOEXEC|ST_NOSUID):all&~ST_NOEXEC)) return 6;
    }
    const char *files[]={PROP_PROBE,PROP_INTERP,PROP_WRITER,
        "/apex/com.android.runtime/lib/bionic/libc.so",
        "/apex/com.android.runtime/lib/bionic/libdl.so",
        "/apex/com.android.runtime/lib/bionic/libm.so",
        "/system/lib/liblog.so","/system/lib/libc++.so","/linkerconfig/ld.config.txt"};
    for (unsigned j=0;j<sizeof(files)/sizeof(files[0]);++j) {
        struct stat a,b;
        char path[256];
        snprintf(path,sizeof(path),"%s%s",PROP_ROOT,files[j]);
        if (lstat(path,&a) || lstat(files[j],&b) || !S_ISREG(b.st_mode) ||
            a.st_dev!=b.st_dev || a.st_ino!=b.st_ino || b.st_uid!=0 || b.st_gid!=0 ||
            (b.st_mode&07777)!=(j<3?0555:0444)) return 7;
    }
    puts("r800-property-disk: PASS block-ro=1 ext4-ro=1 same-inode=1 backing-nosuid=1 system-nosuid=0 nodev=1");
    return 0;
}
#endif

#if defined(GALWEAR_WEAR51_DEV_ROOT_LABEL) && !defined(GALWEAR_WEAR51_DISK_POLICY)
static int property_label_matches(const char *path, const char *context)
{
    char buf[256];
    ssize_t n=lgetxattr(path,"security.selinux",buf,sizeof(buf));
    size_t size=strlen(context)+1;
    return n==(ssize_t)size && !memcmp(buf,context,size);
}

static int property_storage(int logfd)
{
    const char *dir="/dev/__properties__";
    const char *dest="/dev/__properties__/property_info";
    struct stat st;
    struct statfs fs;
    const char *context="u:object_r:property_info:s0";
    if (!read_equals("/galwear-property-mode",context)) return 1;
    int device_mode=read_equals("/galwear-property-create-mode","device");
    if (!device_mode && !read_equals("/galwear-property-create-mode","default")) return 1;
    /* A fresh child confines the requested creation context to one mkdir.
     * The kernel still checks the original policy, including create and
     * filesystem associate permissions. No relabel or policy modification. */
    pid_t child=fork();
    if (child<0) return 24;
    if (!child) {
        if (write_context("/proc/self/attr/fscreate","u:object_r:properties_device:s0")) _exit(25);
        umask(0);
        _exit(mkdir(dir,0711) ? 2 : 0);
    }
    int status;
    if (waitpid(child,&status,0)!=child || !WIFEXITED(status)) return 26;
    if (WEXITSTATUS(status)) return WEXITSTATUS(status);
    if (emit(logfd,"r800-property-create: directory-fscreate=PASS child-exit=0")) return 27;
    if (lstat(dir,&st) || !S_ISDIR(st.st_mode)) return 15;
    char msg[256], actual[128]={0};
    ssize_t nlabel=lgetxattr(dir,"security.selinux",actual,sizeof(actual)-1);
    if (nlabel<=0 || nlabel>=(ssize_t)sizeof(actual)) return 16;
    actual[nlabel]=0;
    for (size_t j=0;actual[j];++j) {
        char ch=actual[j];
        if (!((ch>='a'&&ch<='z')||(ch>='A'&&ch<='Z')||
              (ch>='0'&&ch<='9')||ch=='_'||ch==':')) return 16;
    }
    snprintf(msg,sizeof(msg),"r800-property-dir: initial=%s uid=%u gid=%u mode=%04o",
             actual,(unsigned)st.st_uid,(unsigned)st.st_gid,(unsigned)(st.st_mode&0777));
    if (emit(logfd,msg)) return 17;
    if (st.st_uid!=0 || st.st_gid!=0) return 18;
    if (statfs(dir,&fs) || (unsigned long)fs.f_type!=0x01021994UL) return 19;
    if ((st.st_mode&0777)!=0711 && chmod(dir,0711)) return 20;
    /* Creation itself must provide the expected label. Do not repair it. */
    if (!property_label_matches(dir,"u:object_r:properties_device:s0")) return 21;
    if (!property_label_matches(dir,"u:object_r:properties_device:s0") ||
        lstat(dir,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=0 ||
        st.st_gid!=0 || (st.st_mode&0777)!=0711 ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 22;
    snprintf(msg,sizeof(msg),"r800-property-dir: final=properties_device restore=0 mode=0711");
    if (emit(logfd,msg)) return 23;
    int src=open("/galwear-property-info",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (src<0 || fstat(src,&st) || !S_ISREG(st.st_mode) ||
        st.st_size<24 || st.st_size>4*1024*1024) return 4;
    size_t size=(size_t)st.st_size, off=0;
    unsigned char *data=malloc(size);
    if (!data) return 5;
    while (off<size) {
        ssize_t n=read(src,data+off,size-off);
        if (n<=0) return 6;
        off+=(size_t)n;
    }
    if (close(src)) return 6;
    child=fork();
    if (child<0) return 24;
    if (!child) {
        /* Separate diagnostic comparison: request only the audited device
         * type for creation, then restore the stock pathname type. */
        if (device_mode && write_context("/proc/self/attr/fscreate","u:object_r:device:s0")) _exit(28);
        umask(0);
        int fd=open(dest,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0444);
        if (fd<0) _exit(7);
        off=0;
        while (off<size) {
            ssize_t n=write(fd,data+off,size-off);
            if (n<=0) _exit(8);
            off+=(size_t)n;
        }
        if (close(fd)) _exit(9);
        _exit(0);
    }
    if (waitpid(child,&status,0)!=child || !WIFEXITED(status)) return 26;
    if (WEXITSTATUS(status)) return WEXITSTATUS(status);
    if (emit(logfd,device_mode ?
        "r800-property-create: file-device-fscreate=PASS child-exit=0" :
        "r800-property-create: file-default-create=PASS child-exit=0")) return 27;
    memset(actual,0,sizeof(actual));
    nlabel=lgetxattr(dest,"security.selinux",actual,sizeof(actual)-1);
    if (nlabel<=0 || nlabel>=(ssize_t)sizeof(actual)) return 29;
    actual[nlabel]=0;
    for (size_t j=0;actual[j];++j) {
        char ch=actual[j];
        if (!((ch>='a'&&ch<='z')||(ch>='A'&&ch<='Z')||
              (ch>='0'&&ch<='9')||ch=='_'||ch==':')) return 29;
    }
    snprintf(msg,sizeof(msg),"r800-property-file: initial=%s",actual);
    if (emit(logfd,msg)) return 30;
    if (device_mode && !property_label_matches(dest,"u:object_r:device:s0")) return 29;
    /* Restore only the exact file context already validated from the donor.
     * A denied restore remains a failure, never a reason to weaken policy. */
    int restore=!property_label_matches(dest,context);
    if (restore && label(dest,context)) return 31;
    if (!property_label_matches(dest,context)) return 9;
    snprintf(msg,sizeof(msg),"r800-property-file: final=property_info restore=%d",restore);
    if (emit(logfd,msg)) return 30;
    int fd=open(dest,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) ||
        st.st_uid!=0 || st.st_gid!=0 || (st.st_mode&0777)!=0444 ||
        st.st_size!=(off_t)size) return 10;
    off=0;
    unsigned char buf[4096];
    while (off<size) {
        size_t remain=size-off;
        ssize_t n=read(fd,buf,remain<sizeof(buf)?remain:sizeof(buf));
        if (n<=0 || memcmp(buf,data+off,(size_t)n)) return 11;
        off+=(size_t)n;
    }
    free(data);
    if (close(fd) || !read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:init:s0")) return 12;
    if (lstat("/dev/__properties__/properties_serial",&st)!=-1 || errno!=ENOENT ||
        lstat("/dev/socket/property_service",&st)!=-1 || errno!=ENOENT) return 13;
    return 0;
}
#ifdef GALWEAR_WEAR51_PROPERTY_DISK
/* Observe the stock policy's create-then-fsetxattr path on empty scratch
 * inodes only. Never create properties_serial or a real context area. */
static int property_writer_label_control(int logfd)
{
    const char *path="/dev/__properties__/galwear-label-control";
    const char *targets[]={"u:object_r:properties_serial:s0","u:object_r:debug_prop:s0"};
    const char *names[]={"serial","debug"};
    struct stat st;
    if (!read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !property_label_matches("/dev/__properties__","u:object_r:properties_device:s0")) return 1;
    for (unsigned i=0;i<2;++i) {
        int fd=open(path,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0444);
        if (fd<0) return 2;
        if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size || st.st_uid!=0 ||
            !property_label_matches(path,"u:object_r:properties_device:s0")) {
            close(fd); unlink(path); return 3;
        }
        int rc=fsetxattr(fd,"security.selinux",targets[i],strlen(targets[i])+1,0);
        int err=rc ? errno : 0;
        int label_ok=property_label_matches(path,rc?"u:object_r:properties_device:s0":targets[i]);
        int close_rc=close(fd);
        int unlink_rc=unlink(path);
        if (!label_ok || close_rc || unlink_rc ||
            lstat(path,&st)!=-1 || errno!=ENOENT ||
            (err!=0 && err!=EACCES && err!=EPERM)) return 4;
        char msg[160];
        snprintf(msg,sizeof(msg),"r800-property-writer-label: target=%s initial=properties_device errno=%d cleanup=PASS",names[i],err);
        if (emit(logfd,msg)) return 5;
    }
    if (!read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        lstat("/dev/__properties__/properties_serial",&st)!=-1 || errno!=ENOENT ||
        lstat("/dev/socket/property_service",&st)!=-1 || errno!=ENOENT) return 6;
    return 0;
}

/* Compare an explicit creation context already used in property_storage.
 * Only an isolated child changes fscreate; PID1 never inherits it. */
static int property_writer_device_control(int logfd)
{
    const char *paths[]={"/dev/__properties__/galwear-device-serial-control",
                         "/dev/__properties__/galwear-device-debug-control"};
    const char *targets[]={"u:object_r:properties_serial:s0","u:object_r:debug_prop:s0"};
    const char *names[]={"serial","debug"};
    struct stat st;
    if (!read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !property_label_matches("/dev/__properties__","u:object_r:properties_device:s0")) return 1;
    for (unsigned i=0;i<2;++i) {
        const char *path=paths[i];
        if (lstat(path,&st)!=-1 || errno!=ENOENT) return 2;
        pid_t child=fork();
        if (child<0) return 2;
        if (!child) {
            if (write_context("/proc/self/attr/fscreate","u:object_r:device:s0")) _exit(80);
            umask(0);
            int fd=open(path,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0444);
            if (fd<0) _exit(81);
            if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size ||
                st.st_uid!=0 || st.st_gid!=0 || (st.st_mode&07777)!=0444 ||
                !property_label_matches(path,"u:object_r:device:s0")) _exit(82);
            int rc=fsetxattr(fd,"security.selinux",targets[i],strlen(targets[i])+1,0);
            int err=rc ? errno : 0;
            if (close(fd) || (err!=0 && err!=EACCES && err!=EPERM)) _exit(83);
            _exit(err);
        }
        int status;
        if (waitpid(child,&status,0)!=child || !WIFEXITED(status)) return 3;
        int err=WEXITSTATUS(status);
        int child_ok=err==0 || err==EACCES || err==EPERM;
        int label_ok=child_ok && property_label_matches(path,err?"u:object_r:device:s0":targets[i]);
        int stat_rc=lstat(path,&st);
        int stat_err=stat_rc ? errno : 0;
        int metadata_ok=!stat_rc && S_ISREG(st.st_mode) && !st.st_size &&
            st.st_uid==0 && st.st_gid==0 && (st.st_mode&07777)==0444;
        dev_t before_dev=metadata_ok?st.st_dev:0;
        ino_t before_ino=metadata_ok?st.st_ino:0;
        int unlink_rc=unlink(path);
        int unlink_err=unlink_rc ? errno : 0;
        int after_rc=lstat(path,&st);
        int after_err=after_rc ? errno : 0;
        /* Stock policy forbids unlink of the serial type. Preserve only this
         * exact negative control in disposable RAM; never alter its label
         * or policy to remove it. The canonical serial path stays absent. */
        struct statfs fs;
        int retained=i==0 && err==0 && label_ok && metadata_ok &&
            unlink_rc==-1 && unlink_err==EACCES && !after_rc &&
            st.st_dev==before_dev && st.st_ino==before_ino &&
            S_ISREG(st.st_mode) && !st.st_size && st.st_uid==0 && st.st_gid==0 &&
            (st.st_mode&07777)==0444 && st.st_nlink==1 &&
            !statfs(path,&fs) && (unsigned long)fs.f_type==0x01021994UL &&
            property_label_matches(path,targets[i]);
        if (retained) {
            if (emit(logfd,"r800-property-device-label: target=serial initial=device errno=0 cleanup=DENIED_RETAINED unlink_errno=13 tmpfs=1")) return 5;
            continue;
        }
        if (!child_ok || !label_ok || !metadata_ok || unlink_rc ||
            after_rc!=-1 || after_err!=ENOENT) {
            char failure[200];
            snprintf(failure,sizeof(failure),
                "r800-property-device-label: target=%s failure child=%d label=%d metadata=%d stat_errno=%d unlink_errno=%d after_errno=%d",
                names[i],err,label_ok,metadata_ok,stat_err,unlink_err,after_err);
            if (emit(logfd,failure)) return 5;
            return 4;
        }
        char msg[160];
        snprintf(msg,sizeof(msg),"r800-property-device-label: target=%s initial=device errno=%d cleanup=PASS",names[i],err);
        if (emit(logfd,msg)) return 5;
    }
    if (!read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        lstat("/dev/__properties__/properties_serial",&st)!=-1 || errno!=ENOENT ||
        lstat("/dev/socket/property_service",&st)!=-1 || errno!=ENOENT) return 6;
    return 0;
}

static int property_guest_child(int logfd,int negative)
{
    int execerr[2];
    if (pipe2(execerr,O_CLOEXEC)) return 4;
    pid_t pid=fork();
    if (pid<0) { close(execerr[0]); close(execerr[1]); return 5; }
    if (!pid) {
        close(execerr[0]);
        int input=open("/dev/null",O_RDWR|O_CLOEXEC);
        if (input<0) _exit(80);
        for (int i=0;i<3;++i)
            if (dup2(input,i)<0 || fcntl(i,F_SETFD,0)<0) _exit(80);
        if (input>2) close(input);
        char *const args[]={PROP_PROBE,negative?"--guest-linkage-negative":"--guest-linkage",NULL};
        char *const env[]={"ANDROID_ROOT=/system","ANDROID_RUNTIME_ROOT=/apex/com.android.runtime",NULL};
        if (setgroups(0,NULL) || write_context("/proc/self/attr/exec","u:r:shell:s0") ||
            setgid(2000) || setuid(2000)) _exit(83);
        execve(PROP_PROBE,args,env);
        int saved_errno=errno;
        if (write(execerr[1],&saved_errno,sizeof(saved_errno))!=(ssize_t)sizeof(saved_errno)) _exit(82);
        _exit(81);
    }
    close(execerr[1]);
    int status;
    if (waitpid(pid,&status,0)!=pid) { close(execerr[0]); return 6; }
    int exec_errno=0;
    ssize_t err_bytes=read(execerr[0],&exec_errno,sizeof(exec_errno));
    int err_close=close(execerr[0]);
    if (err_close || (err_bytes!=0 && (err_bytes!=(ssize_t)sizeof(exec_errno) ||
        exec_errno<1 || exec_errno>4095 || !WIFEXITED(status) || WEXITSTATUS(status)!=81))) return 7;
    if (!err_bytes && WIFEXITED(status) && WEXITSTATUS(status)==(negative?71:70)) return 0;
    char msg[128];
    if (err_bytes==(ssize_t)sizeof(exec_errno))
        snprintf(msg,sizeof(msg),"r800-property-guest: child=exit code=81 errno=%d",exec_errno);
    else
        snprintf(msg,sizeof(msg),"r800-property-guest: child=%s code=%d",
            WIFEXITED(status)?"exit":"signal",WIFEXITED(status)?WEXITSTATUS(status):WTERMSIG(status));
    return emit(logfd,msg) ? 3 : 8;
}

static int property_guest_linkage(int logfd)
{
    if (!property_label_matches(PROP_PROBE,"u:object_r:shell_exec:s0") ||
        !property_label_matches(PROP_INTERP,"u:object_r:system_linker_exec:s0") ||
        !property_label_matches("/apex/com.android.runtime/lib/bionic/libc.so","u:object_r:system_lib_file:s0") ||
        !property_label_matches("/linkerconfig/ld.config.txt","u:object_r:linkerconfig_file:s0")) return 1;
    if (!read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:init:s0")) return 10;
    struct stat guard;
    if (lstat("/dev/__properties__/properties_serial",&guard)!=-1 || errno!=ENOENT ||
        lstat("/dev/socket/property_service",&guard)!=-1 || errno!=ENOENT) return 11;
    if (launch_ueventd("null") || launch_ueventd("urandom")) return 2;
    if (emit(logfd,"r800-property-guest: devices=PASS labels=PASS")) return 3;
    int child=property_guest_child(logfd,0);
    if (child) return child;
    child=property_guest_child(logfd,1);
    if (child) return child;
    if (!read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:init:s0")) return 10;
    struct stat st;
    if (lstat("/dev/__properties__/properties_serial",&st)!=-1 || errno!=ENOENT ||
        lstat("/dev/socket/property_service",&st)!=-1 || errno!=ENOENT) return 11;
    return emit(logfd,"r800-property-guest: linkage=PASS symbols=6 positive-exit=70 negative-exit=71 domain=shell uid=2000") ? 3 : 0;
}
#endif
#endif

#ifdef GALWEAR_WEAR51_INIT_DISK_POLICY
#if defined(GALWEAR_WEAR51_DISK_POLICY) || defined(GALWEAR_WEAR51_PROPERTY_DISK) || defined(GALWEAR_WEAR51_SM_PREREQUISITES) || defined(GALWEAR_WEAR51_UEVENTD_BINDER)
#error "Original init disk policy is a separate noexec experiment"
#endif
#if defined(GALWEAR_WEAR51_APEXD_EXEC)
#if defined(GALWEAR_WEAR51_APEX_DISK_POLICY) || defined(GALWEAR_WEAR51_INIT_STOCK) || defined(GALWEAR_WEAR51_INIT_LINKER_LIST) || defined(GALWEAR_WEAR51_INIT_INTERP) || defined(GALWEAR_WEAR51_INIT_DEFAULTS)
#error "APEXD execution must be isolated"
#endif
#define INIT_DISK "/mnt/apexd_exec"
#define INIT_DISK_SERIAL "galwear-apexd_exec"
#define INIT_DISK_CHECK "/system/bin/apexd"
#elif defined(GALWEAR_WEAR51_APEX_DISK_POLICY)
#if defined(GALWEAR_WEAR51_INIT_STOCK) || defined(GALWEAR_WEAR51_INIT_LINKER_LIST) || defined(GALWEAR_WEAR51_INIT_INTERP) || defined(GALWEAR_WEAR51_INIT_DEFAULTS)
#error "APEX policy access is non-executable and independent"
#endif
#define INIT_DISK "/mnt/apex_payload"
#define INIT_DISK_SERIAL "galwear-apex_payload"
#define INIT_DISK_CHECK "/system/bin/apexd"
#else
#define INIT_DISK "/mnt/init_payload"
#define INIT_DISK_SERIAL "galwear-init_payload"
#define INIT_DISK_CHECK "/system/bin/init"
#endif
#if (defined(GALWEAR_WEAR51_INIT_LINKER_LIST) + defined(GALWEAR_WEAR51_INIT_INTERP) + defined(GALWEAR_WEAR51_INIT_STOCK)) > 1 || (defined(GALWEAR_WEAR51_INIT_DEFAULTS) && (defined(GALWEAR_WEAR51_INIT_LINKER_LIST) || defined(GALWEAR_WEAR51_INIT_INTERP)))
#error "Direct linker, diagnostic PT_INTERP and stock init must be separate"
#endif
#ifdef GALWEAR_WEAR51_INIT_INTERP
#define INTERP_PROBE "/galwear-init-interp-probe"
#endif
#define INIT_CHILD_PREFIX "r800-init-linker: "
#define INIT_CHILD_MODE "list-only"
#if defined(GALWEAR_WEAR51_INIT_STOCK) || defined(GALWEAR_WEAR51_APEXD_EXEC)
/* Like the normal property PID1 transition, the original init_exec
 * inode needs a canonical mount that permits the policy transition.
 * The underlying private disk stays read-only, noexec, nosuid. */
#define INIT_SYSTEM_FLAGS (ST_RDONLY|ST_NODEV)
#elif defined(GALWEAR_WEAR51_INIT_LINKER_LIST) || defined(GALWEAR_WEAR51_INIT_INTERP)
#define INIT_SYSTEM_FLAGS (ST_RDONLY|ST_NOSUID|ST_NODEV)
#else
#define INIT_SYSTEM_FLAGS (ST_RDONLY|ST_NOSUID|ST_NODEV|ST_NOEXEC)
#endif
static char init_manifest[16384];

#if defined(GALWEAR_WEAR51_INIT_INTERP) || defined(GALWEAR_WEAR51_INIT_STOCK) || defined(GALWEAR_WEAR51_APEXD_EXEC)
static int init_interp_devices(int loaded)
{
    const char *paths[]={"/dev/null","/dev/urandom"};
    const char *contexts[]={"u:object_r:null_device:s0","u:object_r:random_device:s0"};
    const unsigned minors[]={3,9};
    for (unsigned i=0;i<2;++i) {
        struct stat st;
        int rc=loaded?label(paths[i],contexts[i]):
            (mknod(paths[i],S_IFCHR|0666,makedev(1,minors[i])) || chmod(paths[i],0666));
        if (rc || lstat(paths[i],&st) || !S_ISCHR(st.st_mode) ||
            major(st.st_rdev)!=1 || minor(st.st_rdev)!=minors[i] ||
            st.st_uid || st.st_gid || (st.st_mode&07777)!=0666) return 1;
    }
    return 0;
}
#endif


#ifdef GALWEAR_WEAR51_APEXD_LOOP_PROBE
#ifndef GALWEAR_WEAR51_APEXD_EXEC
#error "Loop observation requires the separate apexd diagnostic"
#endif
/* Read-only registration/transport observations in a disposable virt guest.
 * Do not create a mapping, attach a backing file or issue loop ioctls. */
#ifdef GALWEAR_WEAR51_APEXD_DM_PROBE
/* Kernel devtmpfs may use upstream mapper/control rather than Android's
 * ueventd /dev/device-mapper. Observe actual nodes without opening them. */
static int apexd_dm_devtmpfs(void)
{
    const char *paths[]={"/dev/mapper/control","/dev/device-mapper"};
    unsigned mask=0;
    if (!read_equals("/sys/class/misc/device-mapper/dev","10:236")) return 1;
    for (unsigned i=0;i<2;++i) {
        struct stat st;
        if (lstat(paths[i],&st)) {
            if (errno!=ENOENT) return 1;
            continue;
        }
        if (!S_ISCHR(st.st_mode) || major(st.st_rdev)!=10 || minor(st.st_rdev)!=236) return 1;
        mask|=1U<<i;
    }
    if (!mask) return 1;
    printf("r800-apexd-dm: devtmpfs=PASS control=10:236 nodes=%u\n",mask);
    return 0;
}
static int apexd_dm_tmpfs(void)
{
    const char *paths[]={"/dev/mapper/control","/dev/device-mapper","/apex"};
    for (unsigned i=0;i<3;++i) {
        struct stat st;
        if (!lstat(paths[i],&st) || errno!=ENOENT) return 1;
    }
    puts("r800-apexd-dm: tmpfs=PASS dm-nodes-absent=1 apex-root-absent=1");
    return 0;
}
#endif

static int apexd_loop_devtmpfs(void)
{
    const char *paths[]={"/dev/loop-control","/dev/loop0","/dev/loop1"};
    const char *sysfs[]={"/sys/class/misc/loop-control/dev","/sys/block/loop0/dev","/sys/block/loop1/dev"};
    const char *ids[]={"10:237","7:0","7:1"};
    const unsigned majors[]={10,7,7},minors[]={237,0,1};
    for (unsigned i=0;i<3;++i) {
        struct stat st;
        if (!read_equals(sysfs[i],ids[i]) || lstat(paths[i],&st) ||
            (i==0 ? !S_ISCHR(st.st_mode) : !S_ISBLK(st.st_mode)) ||
            major(st.st_rdev)!=majors[i] || minor(st.st_rdev)!=minors[i]) return 1;
    }
    puts("r800-apexd-loop: devtmpfs=PASS control=10:237 loop0=7:0 loop1=7:1");
    return 0;
}

static int apexd_loop_tmpfs(void)
{
    const char *paths[]={"/dev/loop-control","/dev/loop0","/dev/loop1","/dev/block/loop0","/dev/block/loop1"};
    for (unsigned i=0;i<5;++i) {
        struct stat st;
        if (!lstat(paths[i],&st) || errno!=ENOENT) return 1;
    }
    puts("r800-apexd-loop: tmpfs=PASS loop-nodes-absent=1");
    return 0;
}
#endif

static int init_disk_prepare(void)
{
    struct stat st,a,b;
    struct statvfs vfs;
    struct statfs fs;
    unsigned long flags=MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC;
    unsigned long expected=ST_RDONLY|ST_NOSUID|ST_NODEV|ST_NOEXEC;
    if (mount("devtmpfs","/dev","devtmpfs",MS_NOSUID|MS_NOEXEC,NULL) ||
        mkdir("/mnt",0755) || mkdir(INIT_DISK,0755)) return 1;
#ifdef GALWEAR_WEAR51_APEXD_LOOP_PROBE
    if (apexd_loop_devtmpfs()) return 18;
#ifdef GALWEAR_WEAR51_APEXD_DM_PROBE
    if (apexd_dm_devtmpfs()) return 19;
#endif
#endif
    if (!read_equals("/sys/block/vda/serial",INIT_DISK_SERIAL) ||
        !lstat("/dev/vdb",&st) || errno!=ENOENT) return 2;
    int fd=open("/dev/vda",O_RDONLY|O_NOFOLLOW|O_CLOEXEC),ro=0;
    if (fd<0 || fstat(fd,&st) || !S_ISBLK(st.st_mode) ||
        ioctl(fd,GALWEAR_BLKROGET,&ro) || ro!=1 || close(fd)) return 3;
    if (mount("/dev/vda",INIT_DISK,"ext4",flags,"noload") || umount("/dev") ||
        rename("/system/bin/init",TARGET) ||
        mount(INIT_DISK "/system","/system",NULL,MS_BIND,NULL)) return 4;
#if defined(GALWEAR_WEAR51_INIT_STOCK) || defined(GALWEAR_WEAR51_APEXD_EXEC)
    if (mount(NULL,"/system",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NODEV,NULL)) return 7;
#elif defined(GALWEAR_WEAR51_INIT_LINKER_LIST) || defined(GALWEAR_WEAR51_INIT_INTERP)
    if (mount(NULL,"/system",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV,NULL)) return 7;
#endif
    if (statfs("/system",&fs) || (unsigned long)fs.f_type!=0xef53UL ||
        statvfs("/system",&vfs) || (vfs.f_flag&expected)!=INIT_SYSTEM_FLAGS ||
        statvfs(INIT_DISK,&vfs) || (vfs.f_flag&expected)!=expected ||
        lstat(INIT_DISK INIT_DISK_CHECK,&a) || lstat(INIT_DISK_CHECK,&b) ||
        !S_ISREG(b.st_mode) || a.st_dev!=b.st_dev || a.st_ino!=b.st_ino) return 5;
#ifdef GALWEAR_WEAR51_APEXD_EXEC
    if (lstat(INIT_DISK "/system/bin/bootstrap/linker",&a) ||
        lstat("/system/bin/bootstrap/linker",&b) || !S_ISREG(b.st_mode) ||
        a.st_dev!=b.st_dev || a.st_ino!=b.st_ino || (b.st_mode&07777)!=0555)
        return 17;
#endif
#ifdef GALWEAR_WEAR51_APEX_DISK_POLICY
    if (mkdir("/apex",0755) || mount(INIT_DISK "/apex","/apex",NULL,MS_BIND,NULL) ||
        statvfs("/apex",&vfs) || (vfs.f_flag&expected)!=expected ||
        lstat(INIT_DISK "/apex",&a) || lstat("/apex",&b) || !S_ISDIR(b.st_mode) ||
        a.st_dev!=b.st_dev || a.st_ino!=b.st_ino) return 16;
    puts("r800-apex-policy: canonical-apex=PASS same-inode=1 ro=1 noexec=1");
#endif
#ifdef GALWEAR_WEAR51_INIT_DEFAULTS
    const char *targets[]={"/vendor","/apex"};
    const char *sources[]={INIT_DISK "/vendor",INIT_DISK "/apex"};
    for (unsigned i=0;i<2;++i) {
        if (mkdir(targets[i],0755) || mount(sources[i],targets[i],NULL,MS_BIND,NULL) ||
            statvfs(targets[i],&vfs) || (vfs.f_flag&expected)!=expected ||
            lstat(sources[i],&a) || lstat(targets[i],&b) || !S_ISDIR(b.st_mode) ||
            a.st_dev!=b.st_dev || a.st_ino!=b.st_ino) return 13;
    }
    const char *files[]={"/system/build.prop","/vendor/build.prop"};
    const char *backing[]={INIT_DISK "/system/build.prop",INIT_DISK "/vendor/build.prop"};
    for (unsigned i=0;i<2;++i)
        if (lstat(files[i],&a) || lstat(backing[i],&b) || !S_ISREG(a.st_mode) ||
            a.st_dev!=b.st_dev || a.st_ino!=b.st_ino) return 14;
    puts("r800-init-defaults: mounts=PASS vendor-ro=1 apex-ro=1 noexec=1 same-inode=1");
#ifdef GALWEAR_WEAR51_INIT_APEX_PREP
    /* Only a labelled empty mountpoint alias, never an activated APEX.
     * The host verifies the exact donor platform rule for both paths. */
    if (mkdir("/bootstrap-apex",0755) ||
        mount(INIT_DISK "/apex","/bootstrap-apex",NULL,MS_BIND,NULL) ||
        statvfs("/bootstrap-apex",&vfs) || (vfs.f_flag&expected)!=expected ||
        lstat("/apex",&a) || lstat("/bootstrap-apex",&b) || !S_ISDIR(b.st_mode) ||
        a.st_dev!=b.st_dev || a.st_ino!=b.st_ino) return 15;
    puts("r800-stock-apex: bootstrap-mountpoint=PASS empty-alias=1 ro=1 noexec=1");
#endif
#endif
    fd=open("/galwear-init-policy.list",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size<=0 ||
        st.st_size>=(off_t)sizeof(init_manifest)) return 6;
    size_t size=(size_t)st.st_size,off=0;
    while (off<size) {
        ssize_t n=read(fd,init_manifest+off,size-off);
        if (n<=0) return 6;
        off+=(size_t)n;
    }
    if (close(fd) || memchr(init_manifest,0,size) || init_manifest[size-1]!='\n') return 6;
    init_manifest[size]=0;
#if defined(GALWEAR_WEAR51_APEXD_EXEC)
    puts("r800-apexd-exec: mount=PASS block-ro=1 backing-noexec=1 backing-nosuid=1 system-ro=1 system-nodev=1 same-inode=1");
#elif defined(GALWEAR_WEAR51_INIT_STOCK)
    puts("r800-stock-init: mount=PASS block-ro=1 ext4-ro=1 nodev=1 same-inode=1 backing-noexec=1 backing-nosuid=1 system-nosuid=0");
#elif defined(GALWEAR_WEAR51_INIT_LINKER_LIST) || defined(GALWEAR_WEAR51_INIT_INTERP)
    puts("r800-init-policy: mount=PASS block-ro=1 ext4-ro=1 nosuid=1 nodev=1 noexec=0 same-inode=1 backing-noexec=1");
#else
    puts("r800-init-policy: mount=PASS block-ro=1 ext4-ro=1 nosuid=1 nodev=1 noexec=1 same-inode=1");
#endif
    return 0;
}

#ifdef GALWEAR_WEAR51_ZYGOTE_RC_ACCESS
static int zygote_rc_alias_access(int logfd)
{
    const char *alias="/system/etc/init/hw/init.boringssl.zygote32.rc";
    const char *target="/system/etc/init/hw/init.boringssl.zygote64_32.rc";
    const char *name="init.boringssl.zygote64_32.rc";
    char link[128],context[128];
    struct stat ls,ts,opened;
    ssize_t n=readlink(alias,link,sizeof(link));
    if (n!=(ssize_t)strlen(name) || memcmp(link,name,strlen(name)) ||
        lstat(alias,&ls) || !S_ISLNK(ls.st_mode) || ls.st_uid || ls.st_gid ||
        (ls.st_mode&07777)!=0777 || ls.st_size!=n ||
        lstat(target,&ts) || !S_ISREG(ts.st_mode) || ts.st_uid || ts.st_gid ||
        (ts.st_mode&07777)!=0444 || ts.st_size!=392) return 1;
    n=lgetxattr(alias,"security.selinux",context,sizeof(context));
    if (n<=0 || n>=(ssize_t)sizeof(context)) return 2;
    if (context[n-1]=='\0') --n;
    context[n]=0;
    if (strcmp(context,"u:object_r:system_file:s0")) return 2;
    int a=open(alias,O_RDONLY|O_CLOEXEC);
    if (a<0) return 3;
    int t=open(target,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (t<0) { close(a); return 3; }
    unsigned char ab[393],tb[393];
    ssize_t an=read(a,ab,sizeof(ab)),tn=read(t,tb,sizeof(tb));
    int same=!fstat(a,&opened) && opened.st_dev==ts.st_dev && opened.st_ino==ts.st_ino;
    int ae=close(a),te=close(t);
    if (ae || te || !same || an!=392 || tn!=392 || memcmp(ab,tb,392) ||
        !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 4;
    return emit(logfd,"r800-zygote-rc: alias=PASS same-inode=1 bytes=392 label=PASS enforcing=1");
}
#endif

#ifdef GALWEAR_WEAR51_ROOT_ENV_ACCESS
static int root_env_access(int logfd)
{
    const char *path="/init.environ.rc";
    struct stat st,opened;
    char context[128];
    if (lstat(path,&st) || !S_ISREG(st.st_mode) || st.st_uid || st.st_gid ||
        (st.st_mode&07777)!=0644 || st.st_size!=621) return 1;
    ssize_t n=lgetxattr(path,"security.selinux",context,sizeof(context));
    if (n<=0 || n>=(ssize_t)sizeof(context)) return 2;
    if (context[n-1]=='\0') --n;
    context[n]=0;
    if (strcmp(context,"u:object_r:rootfs:s0")) return 2;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 3;
    unsigned char buf[622];
    size_t off=0;
    int same=!fstat(fd,&opened) && opened.st_dev==st.st_dev && opened.st_ino==st.st_ino;
    while (off<sizeof(buf)) {
        n=read(fd,buf+off,sizeof(buf)-off);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) break;
        off+=(size_t)n;
    }
    int closed=close(fd);
    if (closed || !same || n!=0 || off!=621 || memchr(buf,0,off) ||
        !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 4;
    return emit(logfd,"r800-root-env: path=/init.environ.rc bytes=621 label=rootfs mode=0644 enforcing=1 PASS");
}
#endif

static int init_disk_access(int logfd,char *manifest_data)
{
    char *save=NULL,previous[160]="";
    unsigned count=0,files=0;
    unsigned long long total=0;
    for (char *line=strtok_r(manifest_data,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
        char path[160]="",expected[96],actual[128],message[256],extra;
        unsigned long long size;
        unsigned mode;
        if (sscanf(line,"%159s %95s %llu %o %c",path,expected,&size,&mode,&extra)!=4 ||
            (strcmp(path,"/system") && strncmp(path,"/system/",8)
#ifdef GALWEAR_WEAR51_APEX_DISK_POLICY
             && strcmp(path,"/apex") && strcmp(path,"/apex/com.android.runtime")
             && strncmp(path,"/apex/com.android.runtime/",26)
#endif
#ifdef GALWEAR_WEAR51_INIT_DEFAULTS
             && strcmp(path,"/vendor") && strcmp(path,"/vendor/build.prop") && strcmp(path,"/apex")
#endif
            ) || strstr(path,"..") ||
            strcmp(previous,path)>=0 || ++count>256 || size>16ULL*1024*1024) {
            snprintf(message,sizeof(message),"r800-init-policy: FAIL manifest-row=%u path=%s",count+1,path);
            emit(logfd,message);
            return 1;
        }
        struct stat st;
        ssize_t got=lgetxattr(path,"security.selinux",actual,sizeof(actual));
        if (got<=0 || got>=(ssize_t)sizeof(actual)) goto denied;
        if (actual[got-1]=='\0') --got;
        actual[got]='\0';
        if (strcmp(actual,expected) || lstat(path,&st) || st.st_uid || st.st_gid ||
            (unsigned)(st.st_mode&07777)!=mode) goto denied;
        if (size) {
            if (!S_ISREG(st.st_mode) || (unsigned long long)st.st_size!=size) goto denied;
            int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
            if (fd<0) goto denied;
            unsigned char buf[4096];
            ssize_t n;
            unsigned long long read_bytes=0;
            while ((n=read(fd,buf,sizeof(buf)))>0) {
                read_bytes+=(unsigned long long)n;
                if (read_bytes>size) { close(fd); return 2; }
            }
            if (close(fd) || n<0 || read_bytes!=size) goto denied;
            ++files;
            total+=read_bytes;
            if (total>48ULL*1024*1024) return 2;
        } else if (!S_ISDIR(st.st_mode)) goto denied;
        snprintf(message,sizeof(message),"r800-init-policy: path=%s label=PASS bytes=%llu",path,size);
        if (emit(logfd,message)) return 3;
        strcpy(previous,path);
        continue;
denied:
        snprintf(message,sizeof(message),"r800-init-policy: FAIL path=%s errno=%d",path,errno);
        emit(logfd,message);
        return 4;
    }
    if (!count || files<3 || !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 5;
    char end[160];
    snprintf(end,sizeof(end),"r800-init-policy: PASS labels=%u files=%u bytes=%llu domain=init enforcing=1",count,files,total);
    return emit(logfd,end);
}

#ifdef GALWEAR_WEAR51_INIT_LINKER_LIST
static int init_linker_list(int logfd)
{
    /* Fixed --list only. No init main, no service startup. Child output is
     * bounded and forwarded as data, never interpreted as shell commands. */
    int p[2],status=0;
    char data[16384],message[256];
    if (pipe2(p,O_CLOEXEC)) return 1;
    pid_t pid=fork();
    if (pid<0) { close(p[0]); close(p[1]); return 2; }
    if (!pid) {
        close(p[0]);
        close(logfd);
        struct rlimit core={0,0};
        if (setrlimit(RLIMIT_CORE,&core) || dup2(p[1],STDOUT_FILENO)<0 ||
            dup2(p[1],STDERR_FILENO)<0) _exit(125);
        close(p[1]);
        alarm(10);
        char *const args[]={"/system/bin/bootstrap/linker","--list","/system/bin/init",NULL};
        char *const env[]={"ANDROID_ROOT=/system",NULL};
        execve(args[0],args,env);
        dprintf(STDERR_FILENO,"execve errno=%d\n",errno);
        _exit(126);
    }
    close(p[1]);
    if (emit(logfd,INIT_CHILD_PREFIX "fork=PASS mode=" INIT_CHILD_MODE)) {
        close(p[0]); kill(pid,SIGKILL); waitpid(pid,NULL,0); return 3;
    }
    size_t off=0;
    int failed=0,eof=0;
    struct timespec start,now;
    if (clock_gettime(CLOCK_MONOTONIC,&start)) failed=1;
    while (!failed && !eof) {
        if (clock_gettime(CLOCK_MONOTONIC,&now) || now.tv_sec-start.tv_sec>=12 ||
            off>=sizeof(data)-1) { failed=1; break; }
        struct pollfd f={.fd=p[0],.events=POLLIN};
        int rc=poll(&f,1,100);
        if (rc<0) { if (errno==EINTR) continue; failed=1; break; }
        if (!rc) continue;
        ssize_t n=read(p[0],data+off,sizeof(data)-1-off);
        if (n<0) { if (errno==EINTR) continue; failed=1; break; }
        if (!n) eof=1;
        else off+=(size_t)n;
    }
    close(p[0]);
    pid_t got=0;
    for (unsigned i=0;!failed && i<120;++i) {
        got=waitpid(pid,&status,WNOHANG);
        if (got==pid) break;
        if (got<0 && errno!=EINTR) { failed=1; break; }
        const struct timespec delay={0,100000000};
        nanosleep(&delay,NULL);
    }
    if (got!=pid) { kill(pid,SIGKILL); waitpid(pid,NULL,0); failed=1; }
    if (failed || !off || data[off-1]!='\n' || memchr(data,0,off)) {
        emit(logfd,INIT_CHILD_PREFIX "FAIL bounded-output-or-child");
        return 4;
    }
    data[off]=0;
    char *save=NULL;
    for (char *line=strtok_r(data,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
        if (strlen(line)>200) return 5;
        /* Kernel messages may trim a leading tab; preserve content after prefix. */
        while (*line=='\t' || *line==' ') ++line;
        snprintf(message,sizeof(message),INIT_CHILD_PREFIX "output=%s",line);
        if (emit(logfd,message)) return 6;
    }
    snprintf(message,sizeof(message),INIT_CHILD_PREFIX "exit=%d signal=%d bytes=%zu",
             WIFEXITED(status)?WEXITSTATUS(status):-1,WIFSIGNALED(status)?WTERMSIG(status):0,off);
    if (emit(logfd,message) || !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 7;
    /* The host parser, not the diagnostic process, decides whether the list
     * proves the expected dependency closure. Keep heartbeat on linker error. */
    return 0;
}
#endif
#endif

#ifdef GALWEAR_WEAR51_APEXD_LOOP_RESTORE
#ifndef GALWEAR_WEAR51_APEXD_LOOP_PROBE
#error "Loop restoration requires registration and missing-node controls"
#endif
/* Diagnostic ueventd child only. Reproduce fixed device creation with the
 * donor labels; root-only DAC is a diagnostic choice, not a ueventd.rc claim. */
static int loop_write_context(const char *path,const char *context)
{
    int fd=open(path,O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return 1;
    size_t n=strlen(context)+1;
    ssize_t actual=write(fd,context,n);
    return close(fd) || actual!=(ssize_t)n;
}
static const char *const loop_paths[]={"/dev/block","/dev/loop-control","/dev/block/loop0","/dev/block/loop1"};
static const char *const loop_contexts[]={"u:object_r:block_device:s0","u:object_r:loop_control_device:s0",
    "u:object_r:loop_device:s0","u:object_r:loop_device:s0"};
static const unsigned loop_majors[]={0,10,7,7},loop_minors[]={0,237,0,1};

static int loop_node_check(unsigned i)
{
    struct stat st;
    char actual[128];
    size_t size=strlen(loop_contexts[i])+1;
    if (lgetxattr(loop_paths[i],"security.selinux",actual,sizeof(actual))!=(ssize_t)size ||
        memcmp(actual,loop_contexts[i],size) || lstat(loop_paths[i],&st) ||
        st.st_uid || st.st_gid || (st.st_mode&07777)!=(i?0600:0755)) return 1;
    if (!i) return !S_ISDIR(st.st_mode);
    return (i==1?!S_ISCHR(st.st_mode):!S_ISBLK(st.st_mode)) ||
        major(st.st_rdev)!=loop_majors[i] || minor(st.st_rdev)!=loop_minors[i];
}

static int loop_ueventd_create(void)
{
    if (getppid()!=1 || !read_equals("/proc/self/attr/current","u:r:ueventd:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 31;
    umask(0);
    for (unsigned i=0;i<4;++i) {
        struct stat st;
        if (!lstat(loop_paths[i],&st) || errno!=ENOENT) return 40+(int)i;
        if (loop_write_context("/proc/self/attr/fscreate",loop_contexts[i])) return 50+(int)i;
        int rc=i?mknod(loop_paths[i],(i==1?S_IFCHR:S_IFBLK)|0600,
            makedev(loop_majors[i],loop_minors[i])):mkdir(loop_paths[i],0755);
        if (rc) return 60+(int)i;
        if (loop_node_check(i)) return 70+(int)i;
    }
    return 0;
}

static int loop_restore(int fd)
{
    struct statfs fs;
    int rc=0;
    if (statfs("/dev",&fs) || (unsigned long)fs.f_type!=0x01021994UL ||
        label("/dev","u:object_r:device:s0")) rc=20;
    if (!rc) {
        pid_t pid=fork();
        if (pid<0) rc=21;
        else if (!pid) {
            close(fd);
            if (loop_write_context("/proc/self/attr/exec","u:r:ueventd:s0")) _exit(22);
            char *const args[]={TARGET,"--diagnostic-loop-ueventd",NULL};
            char *const env[]={NULL};
            execve(TARGET,args,env);
            _exit(23);
        } else {
            int status;
            rc=waitpid(pid,&status,0)!=pid || !WIFEXITED(status)?24:WEXITSTATUS(status);
        }
    }
    if (!read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 1;
    char msg[128];
    snprintf(msg,sizeof(msg),"r800-apexd-loop-restore: ueventd-exit=%d enforcing=1",rc);
    return emit(fd,msg);
}
#endif

#ifdef GALWEAR_WEAR51_APEXD_DM_RESTORE
#if !defined(GALWEAR_WEAR51_APEXD_DM_PROBE) || !defined(GALWEAR_WEAR51_APEXD_LOOP_RESTORE)
#error "DM restoration requires the independent registration and loop controls"
#endif
static int dm_node_check(void)
{
    struct stat st;
    char actual[128];
    static const char context[]="u:object_r:dm_device:s0";
    return lgetxattr("/dev/device-mapper","security.selinux",actual,sizeof(actual))!=(ssize_t)sizeof(context) ||
        memcmp(actual,context,sizeof(context)) || lstat("/dev/device-mapper",&st) ||
        !S_ISCHR(st.st_mode) || major(st.st_rdev)!=10 || minor(st.st_rdev)!=236 ||
        st.st_uid || st.st_gid || (st.st_mode&07777)!=0600;
}
static int dm_ueventd_create(void)
{
    struct stat st;
    if (getppid()!=1 || !read_equals("/proc/self/attr/current","u:r:ueventd:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 31;
    if (!lstat("/dev/device-mapper",&st) || errno!=ENOENT) return 40;
    if (loop_write_context("/proc/self/attr/fscreate","u:object_r:dm_device:s0")) return 50;
    umask(0);
    if (mknod("/dev/device-mapper",S_IFCHR|0600,makedev(10,236))) return 60;
    return dm_node_check()?70:0;
}
static int dm_restore(int fd)
{
    int rc=0,version_ok=0,major_version=0,minor_version=0,patch_version=0;
    pid_t pid=fork();
    if (pid<0) rc=21;
    else if (!pid) {
        close(fd);
        if (loop_write_context("/proc/self/attr/exec","u:r:ueventd:s0")) _exit(22);
        char *const args[]={TARGET,"--diagnostic-dm-ueventd",NULL};
        char *const env[]={NULL};
        execve(TARGET,args,env);
        _exit(23);
    } else {
        int status;
        rc=waitpid(pid,&status,0)!=pid || !WIFEXITED(status)?24:WEXITSTATUS(status);
    }
    if (!rc) {
        /* Version query only. No DM_DEV_CREATE, table load or mount here. */
        int ctl=open("/dev/device-mapper",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
        if (ctl>=0) {
            struct dm_ioctl request={0};
            request.version[0]=DM_VERSION_MAJOR;
            request.data_size=sizeof(request);
            request.data_start=sizeof(request);
            if (!ioctl(ctl,DM_VERSION,&request) && request.version[0]==DM_VERSION_MAJOR) {
                version_ok=1;
                major_version=(int)request.version[0];
                minor_version=(int)request.version[1];
                patch_version=(int)request.version[2];
            }
            if (close(ctl)) version_ok=0;
        }
    }
    struct stat st;
    if (!lstat("/apex",&st) || errno!=ENOENT ||
        !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 1;
    char msg[160];
    snprintf(msg,sizeof(msg),"r800-apexd-dm-restore: ueventd-exit=%d version-ok=%d version=%d.%d.%d apex-root-absent=1 enforcing=1",
        rc,version_ok,major_version,minor_version,patch_version);
    return emit(fd,msg);
}
#endif

#ifdef GALWEAR_WEAR51_APEXD_APEX_ROOT
#ifndef GALWEAR_WEAR51_APEXD_DM_RESTORE
#error "APEX root experiment requires the independent DM restoration control"
#endif
/* Prepare only an empty, private tmpfs root. The original apexd, not this
 * diagnostic, must create versioned mountpoints. Never mount a payload here. */
static int apexd_apex_root(int fd)
{
    struct stat st;
    struct statfs fs;
    struct statvfs vfs;
    int rc=0,saved=0;
    if (!lstat("/apex",&st) || errno!=ENOENT) rc=1;
    else if (mkdir("/apex",0755)) rc=2;
    else if (label("/apex","u:object_r:apex_mnt_dir:s0")) rc=3;
    else if (mount("tmpfs","/apex","tmpfs",MS_NOSUID|MS_NODEV,"mode=0755,size=4m")) rc=4;
    else if (label("/apex","u:object_r:apex_mnt_dir:s0")) rc=5;
    else if (statfs("/apex",&fs) || (unsigned long)fs.f_type!=0x01021994UL ||
        statvfs("/apex",&vfs) || (vfs.f_flag&(ST_RDONLY|ST_NOSUID|ST_NODEV))!=(ST_NOSUID|ST_NODEV) ||
        lstat("/apex",&st) || !S_ISDIR(st.st_mode) || st.st_uid || st.st_gid ||
        (st.st_mode&07777)!=0755) rc=6;
    else if (!lstat("/apex/com.android.runtime@1",&st) || errno!=ENOENT) rc=7;
    if (rc) saved=errno;
    if (!read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 1;
    char msg[160];
    snprintf(msg,sizeof(msg),"r800-apexd-apex-root: setup-exit=%d errno=%d enforcing=1",rc,saved);
    return emit(fd,msg);
}

#ifdef GALWEAR_WEAR51_APEXD_MOUNT_READBACK
static int apex_member_equal(const char *name, dev_t mounted, unsigned long *bytes)
{
    char a[160],b[160],left[4096],right[4096];
    struct stat x,y;
    snprintf(a,sizeof(a),"/apex/com.android.runtime@1/lib/bionic/%s",name);
    snprintf(b,sizeof(b),"/system/lib/bootstrap/%s",name);
    int in=open(a,O_RDONLY|O_CLOEXEC|O_NOFOLLOW),ref=open(b,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    int ok=0;
    if (in<0 || ref<0 || fstat(in,&x) || fstat(ref,&y) ||
        !S_ISREG(x.st_mode) || !S_ISREG(y.st_mode) || x.st_dev!=mounted ||
        x.st_dev==y.st_dev || x.st_size!=y.st_size || x.st_size<=0 || x.st_size>16*1024*1024) goto out;
    unsigned long total=0;
    for (;;) {
        ssize_t n=read(in,left,sizeof(left)),m=read(ref,right,sizeof(right));
        if (n<0 || n!=m || (n && memcmp(left,right,(size_t)n))) goto out;
        if (!n) break;
        total+=(unsigned long)n;
        if (total>(unsigned long)x.st_size) goto out;
    }
    if (total==(unsigned long)x.st_size) { *bytes=total; ok=1; }
out:
    if (in>=0 && close(in)) ok=0;
    if (ref>=0 && close(ref)) ok=0;
    return ok;
}

static int apexd_mount_readback(int fd)
{
    const char *path="/apex/com.android.runtime@1";
    struct stat root,child;
    struct statfs fs;
    struct statvfs vfs;
    int ext4=0,ro=0,loop=0,distinct=0;
    if (!lstat("/apex",&root) && !lstat(path,&child) && S_ISDIR(child.st_mode)) {
        distinct=child.st_dev!=root.st_dev;
        loop=major(child.st_dev)==7;
        ext4=!statfs(path,&fs) && (unsigned long)fs.f_type==0xef53UL;
        ro=!statvfs(path,&vfs) && (vfs.f_flag&ST_RDONLY)!=0;
    }
    char msg[192];
    snprintf(msg,sizeof(msg),"r800-apexd-mount-readback: ext4=%d ro=%d loop=%d distinct=%d",ext4,ro,loop,distinct);
    if (emit(fd,msg)) return 1;
    const char *names[]={"libc.so","libdl.so","libdl_android.so","libm.so"};
    for (unsigned i=0;i<4;++i) {
        unsigned long bytes=0;
        int equal=ext4 && ro && loop && distinct && apex_member_equal(names[i],child.st_dev,&bytes);
        snprintf(msg,sizeof(msg),"r800-apexd-mount-readback: member=%s equal=%d bytes=%lu",names[i],equal,bytes);
        if (emit(fd,msg)) return 1;
    }
    return !read_equals("/sys/fs/selinux/enforce","1") ||
        emit(fd,"r800-apexd-mount-readback: complete enforcing=1");
}
#endif

#ifdef GALWEAR_WEAR51_APEXD_CANONICAL_RUNTIME
#ifndef GALWEAR_WEAR51_APEXD_MOUNT_READBACK
#error "Canonical Runtime requires independent mount readback"
#endif
/* Check the actual published namespace, never manufacture an alias.
 * ARM32 ELF header and inode identity only; no executable invocation. */
static int apex_runtime_canonical(int fd)
{
    struct stat a,b;
    const char *versioned="/apex/com.android.runtime@1";
    const char *canonical="/apex/com.android.runtime";
    int alias=!stat(versioned,&a) && !stat(canonical,&b) &&
        S_ISDIR(a.st_mode) && S_ISDIR(b.st_mode) && a.st_dev==b.st_dev && a.st_ino==b.st_ino;
    char msg[192];
    snprintf(msg,sizeof(msg),"r800-apexd-canonical: alias-same-inode=%d",alias);
    if (emit(fd,msg)) return 1;
    const char *names[]={"linker","linkerconfig"};
    for (unsigned i=0;i<2;++i) {
        char p[128],q[128];
        unsigned char hdr[52];
        int same=0,arm=0;
        unsigned long bytes=0;
        snprintf(p,sizeof(p),"%s/bin/%s",versioned,names[i]);
        snprintf(q,sizeof(q),"%s/bin/%s",canonical,names[i]);
        int in=open(p,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if (in>=0) {
            if (!fstat(in,&a) && S_ISREG(a.st_mode) && a.st_size>0 && a.st_size<=16*1024*1024) {
                bytes=(unsigned long)a.st_size;
                same=alias && !lstat(q,&b) && S_ISREG(b.st_mode) && a.st_dev==b.st_dev && a.st_ino==b.st_ino;
                if (read(in,hdr,sizeof(hdr))==(ssize_t)sizeof(hdr))
                    arm=hdr[0]==0x7f && hdr[1]=='E' && hdr[2]=='L' && hdr[3]=='F' &&
                        hdr[4]==1 && hdr[5]==1 && hdr[6]==1 && hdr[16]==3 &&
                        hdr[17]==0 && hdr[18]==40 && hdr[19]==0;
            }
            if (close(in)) return 1;
        }
        snprintf(msg,sizeof(msg),"r800-apexd-canonical: member=%s arm32-dyn=%d same-inode=%d bytes=%lu",
            names[i],arm,same,bytes);
        if (emit(fd,msg)) return 1;
    }
    return !read_equals("/sys/fs/selinux/enforce","1") ||
        emit(fd,"r800-apexd-canonical: complete enforcing=1");
}
#endif

static int apexd_apex_root_after(int fd)
{
    struct stat root,child;
    char actual[128],msg[160];
    int state=0,err=0,root_ok=0;
    static const char context[]="u:object_r:apex_mnt_dir:s0";
    if (!lstat("/apex",&root) && S_ISDIR(root.st_mode) &&
        lgetxattr("/apex","security.selinux",actual,sizeof(actual))==(ssize_t)sizeof(context) &&
        !memcmp(actual,context,sizeof(context))) root_ok=1;
    if (lstat("/apex/com.android.runtime@1",&child)) {
        if (errno!=ENOENT) { state=3; err=errno; }
    } else if (root_ok && S_ISDIR(child.st_mode)) state=child.st_dev==root.st_dev?1:2;
    else state=3;
    if (!read_equals("/sys/fs/selinux/enforce","1")) return 1;
    snprintf(msg,sizeof(msg),"r800-apexd-apex-root: post-root-label=%d child-state=%d errno=%d enforcing=1",root_ok,state,err);
    return emit(fd,msg);
}
#endif

#ifdef GALWEAR_WEAR51_APEXD_EXEC
static int apexd_execution(int logfd)
{
    /* Diagnostic only: a disposable virt guest, no actual flash devices,
     * no APEX payloads or reboot-on-failure service registration. */
    int p[2],status=0;
    char message[192];
    struct stat null_st;
    char context[128];
    static const char expected[]="u:object_r:null_device:s0";
    ssize_t label_size=lgetxattr("/dev/null","security.selinux",context,sizeof(context));
    if (label_size!=(ssize_t)sizeof(expected) || memcmp(context,expected,sizeof(expected)) ||
        lstat("/dev/null",&null_st) || !S_ISCHR(null_st.st_mode) ||
        major(null_st.st_rdev)!=1 || minor(null_st.st_rdev)!=3 ||
        null_st.st_uid || null_st.st_gid || (null_st.st_mode&07777)!=0666)
        return 6;
    if (emit(logfd,"r800-apexd-devices: null-label=PASS mode=0666")) return 6;
    struct timespec delay={0,10000000};
    if (pipe2(p,O_CLOEXEC|O_NONBLOCK)) return 1;
    pid_t pid=fork();
    if (pid<0) { close(p[0]); close(p[1]); return 2; }
    if (!pid) {
        close(p[0]);
        close(logfd);
        struct rlimit core={0,0};
        int record[2]={1,0};
        if (setrlimit(RLIMIT_CORE,&core) || setgroups(0,NULL) || setgid(1000)) {
            record[1]=errno;
            if (write(p[1],record,sizeof(record))!=(ssize_t)sizeof(record)) _exit(124);
            _exit(125);
        }
        int input=open("/dev/null",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
        struct stat st;
        if (input<0 || fstat(input,&st) || !S_ISCHR(st.st_mode) ||
            st.st_dev!=null_st.st_dev || st.st_ino!=null_st.st_ino) {
            record[1]=input<0?errno:EIO;
            if (write(p[1],record,sizeof(record))!=(ssize_t)sizeof(record)) _exit(124);
            _exit(125);
        }
        for (int i=0;i<3;++i) {
            if (dup2(input,i)<0 || fcntl(i,F_SETFD,0)<0) {
                record[1]=errno;
                if (write(p[1],record,sizeof(record))!=(ssize_t)sizeof(record)) _exit(124);
                _exit(125);
            }
        }
        if (input>2 && close(input)) _exit(124);
        record[0]=2;
        if (write(p[1],record,sizeof(record))!=(ssize_t)sizeof(record)) _exit(125);
        char *const args[]={"/system/bin/apexd","--bootstrap",NULL};
        char *const env[]={"ANDROID_ROOT=/system","PATH=/system/bin:/system/xbin",NULL};
        execve(args[0],args,env);
        record[0]=3; record[1]=errno;
        if (write(p[1],record,sizeof(record))!=(ssize_t)sizeof(record)) _exit(124);
        _exit(126);
    }
    close(p[1]);
    if (emit(logfd,"r800-apexd-exec: fork=PASS target=/system/bin/apexd argument=--bootstrap")) {
        kill(pid,SIGKILL); close(p[0]); return 3;
    }
    snprintf(message,sizeof(message),"r800-apexd-devices: child-pid=%ld",(long)pid);
    if (emit(logfd,message)) { kill(pid,SIGKILL); close(p[0]); return 3; }
    int domain=0,timed_out=0;
    pid_t got=0;
    for (unsigned i=0;i<500;++i) {
        got=waitpid(pid,&status,WNOHANG);
        if (got==pid) break;
        if (got<0 && errno!=EINTR) break;
        nanosleep(&delay,NULL);
    }
    if (got!=pid) {
        timed_out=1;
        (void)kill(pid,SIGKILL);
        for (unsigned i=0;i<100;++i) {
            got=waitpid(pid,&status,WNOHANG);
            if (got==pid) break;
            nanosleep(&delay,NULL);
        }
    }
    int records[4]={0};
    ssize_t n=read(p[0],records,sizeof(records));
    close(p[0]);
    if (got!=pid || (WIFEXITED(status) && WEXITSTATUS(status)==124) ||
        (n!=0 && n!=(ssize_t)(2*sizeof(int)) && n!=(ssize_t)sizeof(records))) {
        emit(logfd,"r800-apexd-exec: FAIL child-or-pipe");
        return 4;
    }
    int ready=(n>= (ssize_t)(2*sizeof(int)) && records[0]==2 && records[1]==0);
    int setup_error=(n==(ssize_t)(2*sizeof(int)) && records[0]==1)?records[1]:0;
    int exec_error=(n==(ssize_t)sizeof(records) && ready && records[2]==3)?records[3]:0;
    snprintf(message,sizeof(message),"r800-apexd-exec: result ready=%d setup_errno=%d exec_errno=%d domain=%d exit=%d signal=%d timeout=%d",
             ready,setup_error,exec_error,domain,WIFEXITED(status)?WEXITSTATUS(status):-1,
             WIFSIGNALED(status)?WTERMSIG(status):0,timed_out);
    if (emit(logfd,message) || !read_equals("/proc/self/attr/current","u:r:init:s0") ||
        !read_equals("/sys/fs/selinux/enforce","1")) return 5;
    return emit(logfd,"r800-apexd-exec: observation-complete enforcing=1");
}
#endif

static int second_stage(const char *minor_arg,char *labels)
{
#ifndef GALWEAR_WEAR51_DISK_POLICY
    (void)labels;
#endif
#ifndef GALWEAR_WEAR51_UEVENTD_BINDER
    (void)minor_arg;
#endif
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
#ifdef GALWEAR_WEAR51_INIT_DISK_POLICY
    if (!labels || init_disk_access(fd,labels)) return 54;
#ifdef GALWEAR_WEAR51_ZYGOTE_RC_ACCESS
    if (zygote_rc_alias_access(fd)) { emit(fd,"r800-zygote-rc: alias=FAIL"); return 56; }
#endif
#ifdef GALWEAR_WEAR51_ROOT_ENV_ACCESS
    int env_result=root_env_access(fd);
    if (env_result) {
        char msg[100];
        snprintf(msg,sizeof(msg),"r800-root-env: FAIL stage=%d errno=%d",env_result,errno);
        emit(fd,msg);
        return 57;
    }
#endif
#ifdef GALWEAR_WEAR51_INIT_LINKER_LIST
    if (init_linker_list(fd)) return 55;
#endif
#ifdef GALWEAR_WEAR51_APEXD_EXEC
#ifdef GALWEAR_WEAR51_APEXD_LOOP_RESTORE
    if (loop_restore(fd)) return 59;
#endif
#ifdef GALWEAR_WEAR51_APEXD_DM_RESTORE
    if (dm_restore(fd)) return 60;
#endif
#ifdef GALWEAR_WEAR51_APEXD_APEX_ROOT
    if (apexd_apex_root(fd)) return 61;
#endif
    if (apexd_execution(fd)) return 58;
#ifdef GALWEAR_WEAR51_APEXD_APEX_ROOT
    if (apexd_apex_root_after(fd)) return 62;
#ifdef GALWEAR_WEAR51_APEXD_MOUNT_READBACK
    if (apexd_mount_readback(fd)) return 63;
#ifdef GALWEAR_WEAR51_APEXD_CANONICAL_RUNTIME
    if (apex_runtime_canonical(fd)) return 64;
#endif
#endif
#endif
#endif
#endif
#ifdef GALWEAR_WEAR51_SM_PREREQUISITES
    /* Retain independent observations even if one interface is denied. */
    if (emit(fd,status_page() ? "r800-sm-prereq: selinux-status=FAIL" :
                               "r800-sm-prereq: selinux-status=PASS version=1 enforcing=1")) return 27;
#ifdef GALWEAR_WEAR51_UEVENTD_BINDER
#ifdef GALWEAR_WEAR51_DEV_ROOT_LABEL
    struct stat dev_st;
    struct statfs dev_fs;
    int dev_ready=!lstat("/dev",&dev_st) && S_ISDIR(dev_st.st_mode) &&
        !statfs("/dev",&dev_fs) && (unsigned long)dev_fs.f_type==0x01021994UL &&
        !label("/dev","u:object_r:device:s0");
    if (emit(fd,dev_ready ? "r800-dev-root: label=PASS context=u:object_r:device:s0" :
                           "r800-dev-root: label=FAIL")) return 30;
    int created=dev_ready ? launch_ueventd(minor_arg) : 44;
#else
    int created=launch_ueventd(minor_arg);
#endif
    char creation[100];
    if (!created)
        snprintf(creation,sizeof(creation),"r800-ueventd: create=PASS domain=u:r:ueventd:s0");
    else
        snprintf(creation,sizeof(creation),"r800-ueventd: create=FAIL exit=%d",created);
    if (emit(fd,creation)) return 29;
    int binder=created ? 1 : binder_version();
#else
    int binder=binder_version();
#endif
    const char *binder_result=binder==0 ? "r800-sm-prereq: binder=PASS version=8" :
        binder==1 ? "r800-sm-prereq: binder=FAIL label" :
        binder==2 ? "r800-sm-prereq: binder=FAIL open" : "r800-sm-prereq: binder=FAIL ioctl";
    if (emit(fd,binder_result) || emit(fd,"r800-sm-prereq: observation-complete")) return 28;
#endif
#if defined(GALWEAR_WEAR51_DEV_ROOT_LABEL) && !defined(GALWEAR_WEAR51_DISK_POLICY)
    if (read_equals("/galwear-property-mode","u:object_r:property_info:s0")) {
        int result=dev_ready ? property_storage(fd) : 14;
        char msg[100];
        snprintf(msg,sizeof(msg),"r800-property-storage: exit=%d",result);
        if (emit(fd,msg)) return 52;
#ifdef GALWEAR_WEAR51_PROPERTY_DISK
        if (!result) {
            int linked=property_guest_linkage(fd);
            snprintf(msg,sizeof(msg),"r800-property-guest: exit=%d",linked);
            if (emit(fd,msg)) return 53;
            if (!linked) {
                int control=property_writer_label_control(fd);
                snprintf(msg,sizeof(msg),"r800-property-writer-label: exit=%d",control);
                if (emit(fd,msg)) return 53;
                if (!control) {
                    int device=property_writer_device_control(fd);
                    snprintf(msg,sizeof(msg),"r800-property-device-label: exit=%d",device);
                    if (emit(fd,msg)) return 53;
                }
            }
        }
#endif
    }
#endif
#ifdef GALWEAR_WEAR51_DISK_POLICY
    int disk_labels=verify_disk_labels(fd,labels);
    if (disk_labels) {
        if (emit(fd,"r800-sm-policy-disk: observation=FAIL")) return 45;
    } else {
        int sm=launch_sm_diagnostic(0);
        char observation[128];
        if (sm>=128 && sm<=255)
            snprintf(observation,sizeof(observation),"r800-sm-domain: observation mask=%d diagnostic-only uid=1000",sm-128);
        else
            snprintf(observation,sizeof(observation),"r800-sm-domain: FAIL exit=%d",sm);
        if (emit(fd,observation)) return 46;
        /* The mode file is private initramfs data, not a donor input.
         * Require successful canonical prerequisites in the same VM. */
        int random_mode=read_equals("/galwear-sm-mount-mode","original-service-urandom");
        int null_mode=random_mode || read_equals("/galwear-sm-mount-mode","original-service-null");
        int kmsg_mode=null_mode || read_equals("/galwear-sm-mount-mode","original-service-kmsg");
        if ((kmsg_mode || read_equals("/galwear-sm-mount-mode","original-service")) &&
            sm>=128 && sm<=255 && ((sm-128)&59)==59) {
            if (kmsg_mode) {
                int result=launch_sm_diagnostic(1);
                char msg[100];
                snprintf(msg,sizeof(msg),"r800-sm-kmsg-parent: exit=%d",result);
                if (emit(fd,msg)) return 48;
            }
            int null_ready=1;
            if (null_mode) {
                int created=launch_ueventd("null");
                int checked=created ? 89 : launch_sm_diagnostic(2);
                char msg[128];
                snprintf(msg,sizeof(msg),"r800-sm-null: create=%d access=%d",created,checked);
                if (emit(fd,msg)) return 49;
                null_ready=!created && !checked;
            }
            int random_ready=1;
            if (random_mode && null_ready) {
                int created=launch_ueventd("urandom");
                int checked=created ? 94 : launch_sm_diagnostic(3);
                char msg[128];
                snprintf(msg,sizeof(msg),"r800-sm-urandom: create=%d access=%d",created,checked);
                if (emit(fd,msg)) return 50;
                random_ready=!created && !checked;
            }
            int timer_ready=1;
            if (random_mode && null_ready && random_ready) {
                int checked=launch_sm_diagnostic(4);
                char msg[100];
                snprintf(msg,sizeof(msg),"r800-sm-timerfd: roundtrip-exit=%d",checked);
                if (emit(fd,msg)) return 51;
                timer_ready=!checked;
            }
            if (null_ready && random_ready && timer_ready && observe_stock_sm(fd,null_mode,random_mode)) return 47;
        }
    }
#endif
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
#ifdef GALWEAR_WEAR51_APEXD_DM_RESTORE
    if (argc==2 && !strcmp(argv[1],"--diagnostic-dm-ueventd")) return dm_ueventd_create();
#endif
#ifdef GALWEAR_WEAR51_APEXD_LOOP_RESTORE
    if (argc==2 && !strcmp(argv[1],"--diagnostic-loop-ueventd")) return loop_ueventd_create();
#endif
#ifdef GALWEAR_WEAR51_DISK_POLICY
    if (argc==2 && !strcmp(argv[1],"--diagnostic-sm-domain")) return sm_diagnostic();
    if (argc==2 && !strcmp(argv[1],"--diagnostic-sm-kmsg")) return sm_kmsg_diagnostic();
    if (argc==2 && !strcmp(argv[1],"--diagnostic-sm-null")) return sm_null_diagnostic();
    if (argc==2 && !strcmp(argv[1],"--diagnostic-sm-urandom")) return sm_urandom_diagnostic();
    if (argc==2 && !strcmp(argv[1],"--diagnostic-sm-timerfd")) return sm_timerfd_diagnostic();
    if (argc==2 && !strcmp(argv[1],"--diagnostic-sm-ping")) return sm_ping_diagnostic(0);
    if (argc==2 && !strcmp(argv[1],"--diagnostic-shell-ping")) return sm_ping_diagnostic(1);
    if (argc==2 && !strcmp(argv[1],"--diagnostic-shell-interface")) return sm_ping_diagnostic(2);
    if (argc==2 && !strcmp(argv[1],"--diagnostic-shell-list")) return sm_list_diagnostic();
    if (argc==2 && !strcmp(argv[1],"--diagnostic-shell-lookup")) return sm_lookup_diagnostic();
#endif
#ifdef GALWEAR_WEAR51_UEVENTD_BINDER
    if (argc==3 && !strcmp(argv[1],"--diagnostic-ueventd")) return ueventd_create(argv[2]);
#endif
    if (getpid()!=1 || setvbuf(stdout,NULL,_IONBF,0)) return 1;
#ifdef GALWEAR_WEAR51_UEVENTD_BINDER
#ifdef GALWEAR_WEAR51_DISK_POLICY
    if (argc==4 && !strcmp(argv[1],"--diagnostic-second-stage")) return second_stage(argv[2],argv[3]);
#else
    if (argc==3 && !strcmp(argv[1],"--diagnostic-second-stage")) return second_stage(argv[2],NULL);
#endif
#else
#ifdef GALWEAR_WEAR51_INIT_DISK_POLICY
    if (argc==3 && !strcmp(argv[1],"--diagnostic-second-stage")) return second_stage(NULL,argv[2]);
#else
    if (argc==2 && !strcmp(argv[1],"--diagnostic-second-stage")) return second_stage(NULL,NULL);
#endif
#endif
    if (argc!=1) return 2;
    puts("r800-readonly-init: NON-RELEASE smoke image; no eMMC mount, no Wear OS handover");
    struct statfs fs;
    if (mount("proc","/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) ||
        mount("sysfs","/sys","sysfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL)) return 3;
#ifdef GALWEAR_WEAR51_PROPERTY_DISK
    int writer_protocol=read_equals("/galwear-property-guest-mode","writer-protocol");
    int writer_socket=writer_protocol || read_equals("/galwear-property-guest-mode","writer-socket");
    int writer_wait=writer_socket || read_equals("/galwear-property-guest-mode","writer-wait");
    int writer_lifecycle=writer_wait || read_equals("/galwear-property-guest-mode","writer-lifecycle");
    int writer_area=writer_lifecycle || read_equals("/galwear-property-guest-mode","writer-area");
    int writer_entry=writer_area || read_equals("/galwear-property-guest-mode","writer-entry");
    int prop_disk=property_disk_prepare();
    if (prop_disk) { printf("r800-property-disk: FAIL exit=%d\n",prop_disk); return 8; }
#endif
#ifdef GALWEAR_WEAR51_DISK_POLICY
    int disk=disk_prepare();
    if (disk) { printf("r800-sm-policy-disk: mount=FAIL exit=%d\n",disk); return 8; }
#endif
#ifdef GALWEAR_WEAR51_INIT_DISK_POLICY
    int init_disk=init_disk_prepare();
    if (init_disk) { printf("r800-init-policy: FAIL mount=%d\n",init_disk); return 8; }
#endif
    const char *dev_options="mode=0755,size=4m";
#ifdef GALWEAR_WEAR51_INIT_STOCK
    dev_options="mode=0755,size=96m";
#endif
#ifdef GALWEAR_WEAR51_PROPERTY_DISK
    if (writer_area) dev_options="mode=0755,size=96m";
#endif
    if (mount("selinuxfs","/sys/fs/selinux","selinuxfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) ||
        statfs("/sys/fs/selinux",&fs) || (unsigned long)fs.f_type!=0xf97cff8cUL ||
        mount("tmpfs","/dev","tmpfs",MS_NOSUID|MS_NOEXEC,dev_options) ||
        mknod("/dev/kmsg",S_IFCHR|0600,makedev(1,11))) return 3;
#ifdef GALWEAR_WEAR51_DISK_POLICY
    /* Only the fresh isolated logging comparison changes DAC. SELinux
     * type and policy are unchanged; the diagnostic child must prove access. */
    if (read_equals("/galwear-sm-mount-mode","original-service-kmsg") ||
        read_equals("/galwear-sm-mount-mode","original-service-null") ||
        read_equals("/galwear-sm-mount-mode","original-service-urandom")) {
        if (chown("/dev/kmsg",0,1000) || chmod("/dev/kmsg",0620)) return 19;
        puts("r800-sm-kmsg-setup: owner=0 group=1000 mode=0620");
    }
#endif
#ifdef GALWEAR_WEAR51_UEVENTD_BINDER
    int n=find_binder_minor();
    if (n<0) return 7;
    char minor_arg[16];
    snprintf(minor_arg,sizeof(minor_arg),"%d",n);
#elif defined(GALWEAR_WEAR51_SM_PREREQUISITES)
    if (prepare_binder()) return 7;
#endif
#ifdef GALWEAR_WEAR51_PROPERTY_DISK
    if (writer_entry && writer_early_devices(0)) return 9;
    if (writer_socket && (mkdir("/dev/socket",0755) || chmod("/dev/socket",0755))) return 9;
#endif
#if defined(GALWEAR_WEAR51_INIT_STOCK)
    if (init_interp_devices(0) || mkdir("/dev/socket",0755)) return 9;
    /* Only the disposable generic virt guest with a fixed boot token
     * is permitted to hand over to the original init binary. */
    char cmdline[1024],compat[512];
    int platform=open("/proc/cmdline",O_RDONLY|O_CLOEXEC);
    if (platform<0) return 11;
    ssize_t pn=read(platform,cmdline,sizeof(cmdline)-1);
    if (close(platform) || pn<=0 || pn>=(ssize_t)sizeof(cmdline)-1) return 11;
    cmdline[pn]=0;
    char *save=NULL;
    unsigned tokens=0,defaults_tokens=0,apex_tokens=0;
    for (char *p=strtok_r(cmdline," \t\r\n",&save);p;p=strtok_r(NULL," \t\r\n",&save)) {
        if (!strcmp(p,"galwear.stock_init_entry=1")) ++tokens;
        if (!strcmp(p,"galwear.stock_init_defaults=1")) ++defaults_tokens;
        if (!strcmp(p,"galwear.stock_apex_prep=1")) ++apex_tokens;
    }
#ifdef GALWEAR_WEAR51_INIT_DEFAULTS
    if (defaults_tokens!=1) return 11;
#else
    if (defaults_tokens) return 11;
#endif
#ifdef GALWEAR_WEAR51_INIT_APEX_PREP
    if (apex_tokens!=1) return 11;
#else
    if (apex_tokens) return 11;
#endif
    platform=open("/proc/device-tree/compatible",O_RDONLY|O_CLOEXEC);
    if (platform<0) return 11;
    pn=read(platform,compat,sizeof(compat));
    if (close(platform) || pn<=0 || pn>=(ssize_t)sizeof(compat) || compat[pn-1]) return 11;
    unsigned matches=0;
    for (size_t i=0;i<(size_t)pn;i+=strlen(compat+i)+1)
        if (!strcmp(compat+i,"linux,dummy-virt")) ++matches;
    if (tokens!=1 || matches!=1) return 11;
    puts("r800-stock-init: prepared pid=1 target=/system/bin/init argument=second_stage");
#elif defined(GALWEAR_WEAR51_INIT_INTERP)
    if (init_interp_devices(0)) return 9;
    puts("r800-init-interp: devices=PASS null=1 urandom=1");
#elif defined(GALWEAR_WEAR51_APEXD_EXEC)
    if (init_interp_devices(0)) return 9;
    puts("r800-apexd-devices: nodes=PASS null=1 urandom=1");
#ifdef GALWEAR_WEAR51_APEXD_LOOP_PROBE
    if (apexd_loop_tmpfs()) return 19;
#ifdef GALWEAR_WEAR51_APEXD_DM_PROBE
    if (apexd_dm_tmpfs()) return 20;
#endif
#endif
#endif
    puts("r800-wear51-transition: tmpfs-dev=ready");
    if (!read_equals("/sys/fs/selinux/enforce","1") || load_policy() ||
        !read_equals("/sys/fs/selinux/enforce","1") ||
        !read_equals("/proc/self/attr/current","u:r:kernel:s0")) return 4;
#ifdef GALWEAR_WEAR51_PROPERTY_DISK
    if (writer_entry) {
        if (writer_early_devices(1)) return 10;
        /* Stock kernel domain cannot label or open console_device.
         * Leave inherited descriptors to the normal exec-time SELinux
         * revalidation. Bionic can repair closed stdio via labeled null.
         * Do not assume kernel-domain stdout is usable after policy load. */
        char *const writer_args[]={PROP_WRITER,writer_protocol?"--writer-protocol":writer_socket?"--writer-socket":writer_wait?"--writer-wait":writer_lifecycle?"--writer-lifecycle":writer_area?"--writer-area":"--writer-entry",NULL};
        char *const writer_env[]={"ANDROID_ROOT=/system","ANDROID_RUNTIME_ROOT=/apex/com.android.runtime",NULL};
        execve(PROP_WRITER,writer_args,writer_env);
        int err=errno;
        printf("r800-property-writer-devices: FAIL stage=exec errno=%d\n",err);
        return 80+(err>0 && err<128?err:0);
    }
#endif
#if defined(GALWEAR_WEAR51_INIT_STOCK)
    if (init_interp_devices(1)) return 10;
    /* The original kernel domain can set the kmsg type but cannot read it
     * back (getattr denial). Stock init must open it after the transition.
     * Do not turn a forbidden kernel-domain read into a handoff prerequisite.
     * The same-head enforcing diagnostic has already read back the donor
     * init_exec inode from the exact read-only image, and init_disk_prepare
     * has checked canonical/backing inode identity. Never relabel that inode. */
    static const char kmsg_context[]="u:object_r:kmsg_device:s0";
    if (lsetxattr("/dev/kmsg","security.selinux",kmsg_context,sizeof(kmsg_context),0)) return 12;
    char *const stock_args[]={"/system/bin/init","second_stage",NULL};
    char *const stock_env[]={"ANDROID_ROOT=/system","PATH=/system/bin:/system/xbin",NULL};
    execve(stock_args[0],stock_args,stock_env);
    return 80+(errno>0 && errno<128?errno:0);
#elif defined(GALWEAR_WEAR51_INIT_INTERP)
    if (init_interp_devices(1) || label(INTERP_PROBE,"u:object_r:init_exec:s0")) return 10;
    /* Use the original kernel-to-init transition, not init-to-init exec.
     * The synthetic ELF is the only permitted target in this build. */
    char *const interp_args[]={INTERP_PROBE,"--bootstrap-interp-pid1",init_manifest,NULL};
    char *const interp_env[]={"ANDROID_ROOT=/system",NULL};
    execve(INTERP_PROBE,interp_args,interp_env);
    return 80+(errno>0 && errno<128?errno:0);
#endif
#ifdef GALWEAR_WEAR51_APEXD_EXEC
    if (init_interp_devices(1)) return 10;
#endif
    if (label(TARGET,"u:object_r:init_exec:s0")) return 5;
#ifdef GALWEAR_WEAR51_UEVENTD_BINDER
#ifdef GALWEAR_WEAR51_DISK_POLICY
    char *const args[]={TARGET,"--diagnostic-second-stage",minor_arg,manifest,NULL};
#else
    char *const args[]={TARGET,"--diagnostic-second-stage",minor_arg,NULL};
#endif
#else
#ifdef GALWEAR_WEAR51_INIT_DISK_POLICY
    char *const args[]={TARGET,"--diagnostic-second-stage",init_manifest,NULL};
#else
    char *const args[]={TARGET,"--diagnostic-second-stage",NULL};
#endif
#endif
    char *const env[]={NULL};
    execve(TARGET,args,env);
    return 6;
}
