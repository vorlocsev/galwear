/* SPDX-License-Identifier: Apache-2.0
 * Diagnostic ARM32 Bionic property-area client/writer for isolated virt.
 * No property_service emulation, no device installation or flash path.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/xattr.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <sys/system_properties.h>
#include <unistd.h>

#ifndef __BIONIC__
#error Android Bionic headers required
#endif
#if !defined(__arm__) || defined(__aarch64__)
#error ARM32 diagnostic only
#endif

static const char name[] = "debug.galwear.property_probe";
static const char area[] = "/dev/__properties__";
static const char info[] = "/dev/__properties__/property_info";
static const char serial_path[] = "/dev/__properties__/properties_serial";
static const char socket_path[] = "/dev/socket/property_service";
static const char token[] = "galwear.property_area=1";

typedef int (*area_init_fn)(void);
typedef int (*add_fn)(const char *, unsigned int, const char *, unsigned int);
typedef int (*update_fn)(prop_info *, const char *, unsigned int);

static ssize_t bounded_read(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap);
    if (close(fd) || n <= 0 || (size_t)n == cap) return -1;
    return n;
}
static int absent(const char *path) {
    struct stat st;
    return lstat(path, &st) == -1 && errno == ENOENT;
}
static int regular_root(const char *path, off_t min, off_t max) {
    struct stat st;
    return !lstat(path, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 &&
           st.st_gid == 0 && st.st_size >= min && st.st_size <= max;
}
static int virt_marker(void) {
    char buf[4096];
    ssize_t n = bounded_read("/proc/cmdline", buf, sizeof(buf));
    if (n < 0) return 0;
    buf[n] = 0;
    char *save = NULL;
    unsigned matches = 0;
    for (char *p = strtok_r(buf, " \t\r\n", &save); p;
         p = strtok_r(NULL, " \t\r\n", &save))
        if (!strcmp(p, token)) ++matches;
    if (matches != 1) return 0;
    n = bounded_read("/proc/device-tree/compatible", buf, sizeof(buf));
    if (n < 0 || buf[n-1] != 0) return 0;
    for (size_t off = 0; off < (size_t)n; off += strlen(buf+off)+1)
        if (!strcmp(buf+off, "linux,dummy-virt")) return 1;
    return 0;
}
static int exact_domain(const char *expected) {
    char buf[128];
    ssize_t n = bounded_read("/proc/self/attr/current", buf, sizeof(buf));
    if (n < 0) return 0;
    if (buf[n-1] == '\n' || buf[n-1] == 0) --n;
    return (size_t)n == strlen(expected) && !memcmp(buf, expected, (size_t)n);
}
static int enforcing(void) {
    char buf[8];
    ssize_t n = bounded_read("/sys/fs/selinux/enforce", buf, sizeof(buf));
    return (n == 1 && buf[0] == '1') || (n == 2 && buf[0] == '1' && buf[1] == '\n');
}
static int safe_area(void) {
    struct stat st;
    struct statfs fs;
    return !lstat(area,&st) && S_ISDIR(st.st_mode) && st.st_uid == 0 &&
           st.st_gid == 0 && !statfs(area,&fs) && (unsigned long)fs.f_type == 0x01021994UL &&
           regular_root(info, 24, 4*1024*1024) && absent(socket_path);
}
struct observation {
    const char *expected;
    unsigned calls;
    int match;
    uint32_t serial;
};
static void receive(void *cookie,const char *key,const char *value,uint32_t serial) {
    struct observation *o = cookie;
    ++o->calls;
    o->match = !strcmp(key,name) && !strcmp(value,o->expected);
    o->serial = serial;
}
static int check(const prop_info *pi,const char *expected,uint32_t *serial) {
    struct observation o = {.expected=expected};
    if (!pi) return 0;
    __system_property_read_callback(pi,receive,&o);
    *serial=o.serial;
    return o.calls==1 && o.match;
}
/* This mode only resolves symbols in the original runtime. It never calls
 * any property writer and is deliberately separate from guest initialization. */
static int linkage_only(void) {
    const char *names[]={"__system_property_area_init","__system_property_add",
        "__system_property_update","__system_property_find",
        "__system_property_read_callback","__system_property_wait"};
    for (size_t j=0;j<sizeof(names)/sizeof(names[0]);++j) {
        void *address=dlsym(RTLD_DEFAULT,names[j]);
        Dl_info info;
        if (!address || !dladdr(address,&info) || !info.dli_fname ||
            strcmp(info.dli_fname,"/apex/com.android.runtime/lib/bionic/libc.so")) {
            fprintf(stderr,"property-linkage: unresolved index=%zu\n",j);
            return 31;
        }
    }
    puts("r800-wear51-property-linkage: symbols=6 provider=original-libc");
    return 0;
}
/* Dedicated disposable boot; only original-runtime entry, no property writes. */
static int writer_entry(void) {
    struct stat st;
    struct statfs fs;
    if (getpid()!=1 || getuid()!=0 || getgid()!=0 ||
        !exact_domain("u:r:init:s0") || !enforcing() ||
        statfs("/dev",&fs) || (unsigned long)fs.f_type!=0x01021994UL ||
        !absent(serial_path) || !absent(socket_path)) return 40;
    static const char context[]="u:object_r:kmsg_device:s0";
    if (lsetxattr("/dev/kmsg","security.selinux",context,sizeof(context),0)) return 41;
    char actual[128];
    ssize_t size=lgetxattr("/dev/kmsg","security.selinux",actual,sizeof(actual));
    if (size!=(ssize_t)sizeof(context) || memcmp(actual,context,sizeof(context))) return 42;
    int fd=open("/dev/kmsg",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0 || fstat(fd,&st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev)!=1 || minor(st.st_rdev)!=11) return 43;
    const char domain[]="<6>r800-wear51-transition: domain=u:r:init:s0 enforce=1\n";
    const char transition[]="<6>r800-wear51-transition: PASS diagnostic-only stock-init=not-started\n";
    if (write(fd,domain,sizeof(domain)-1)!=(ssize_t)(sizeof(domain)-1) ||
        write(fd,transition,sizeof(transition)-1)!=(ssize_t)(sizeof(transition)-1)) return 44;
    static const char *paths[]={"/dev/null","/dev/urandom"};
    static const char *labels[]={"u:object_r:null_device:s0","u:object_r:random_device:s0"};
    static const unsigned minors[]={3,9};
    for (unsigned i=0;i<2;++i) {
        size_t len=strlen(labels[i])+1;
        if (lgetxattr(paths[i],"security.selinux",actual,sizeof(actual))!=(ssize_t)len ||
            memcmp(actual,labels[i],len)) return 50;
        int dev=open(paths[i],(i?O_RDONLY:O_RDWR)|O_NOFOLLOW|O_CLOEXEC);
        if (dev<0) return 51;
        int bad=fstat(dev,&st) || !S_ISCHR(st.st_mode) ||
            major(st.st_rdev)!=1 || minor(st.st_rdev)!=minors[i] ||
            st.st_uid!=0 || st.st_gid!=0 || (st.st_mode&07777)!=0666;
        if (close(dev) || bad) return 52;
    }
    const char devices[]="<6>r800-property-writer-devices: init-verified=PASS null=1 urandom=1\n";
    if (write(fd,devices,sizeof(devices)-1)!=(ssize_t)(sizeof(devices)-1)) return 53;
    if (linkage_only()) return 45;
    const char marker[]="<6>r800-property-writer-entry: PASS pid=1 abi=arm domain=init uid=0 symbols=6 area=not-initialized\n";
    if (write(fd,marker,sizeof(marker)-1)!=(ssize_t)(sizeof(marker)-1)) return 46;
    const struct timespec delay={5,0};
    for (unsigned seq=1;seq!=0;){
        if (nanosleep(&delay,NULL)) continue;
        if (!enforcing() || !exact_domain("u:r:init:s0") ||
            !absent(serial_path) || !absent(socket_path)) return 47;
        char beat[100];
        int n=snprintf(beat,sizeof(beat),"<6>r800-readonly-init: heartbeat %08x\n",seq++);
        if (n<=0 || n>=(int)sizeof(beat) || write(fd,beat,(size_t)n)!=n) return 48;
    }
    return 49;
}

int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"--writer-entry")) return writer_entry();
    if (argc==2 && !strcmp(argv[1],"--linkage-only")) return linkage_only();
    if (argc==2 && (!strcmp(argv[1],"--guest-linkage") ||
                    !strcmp(argv[1],"--guest-linkage-negative"))) {
        /* Linkage is a read-only shell-domain test, not an init writer. */
        if (getppid()!=1 || getuid()!=2000 || getgid()!=2000 ||
            !exact_domain("u:r:shell:s0")) return 32;
        /* The isolated PID1 verifies the kernel marker, storage and enforcing
         * state before launch and after exit. This branch only resolves symbols;
         * the independent VM and property writer guards below remain unchanged. */
        int rc=linkage_only();
        if (rc) return rc;
        /* waitpid is independent of cross-domain stdout permissions.
         * Neither the ordinary linker exit 0 nor a loader failure is PASS. */
        if (!strcmp(argv[1],"--guest-linkage-negative")) {
            dlerror();
            void *unexpected=dlsym(RTLD_DEFAULT,"__galwear_property_missing_control_6f2a");
            const char *error=dlerror();
            return !unexpected && error ? 71 : 36;
        }
        return 70;
    }
    if (argc!=2 || getppid()!=1 || !virt_marker() || !safe_area()) return 20;
    if (!strcmp(argv[1],"--initialize")) {
        if (getuid()!=0 || getgid()!=0 || !exact_domain("u:r:init:s0") ||
            !enforcing() || !absent(serial_path)) return 21;
        area_init_fn init=(area_init_fn)dlsym(RTLD_DEFAULT,"__system_property_area_init");
        add_fn add=(add_fn)dlsym(RTLD_DEFAULT,"__system_property_add");
        update_fn update=(update_fn)dlsym(RTLD_DEFAULT,"__system_property_update");
        if (!init || !add || !update) return 22;
        if (init()!=0 || !regular_root(serial_path,1,4*1024*1024)) return 23;
        if (__system_property_find(name) || add(name,sizeof(name)-1,"ready",5)) return 24;
        const prop_info *pi=__system_property_find(name);
        uint32_t first=0,second=0;
        if (!check(pi,"ready",&first)) return 25;
        if (update((prop_info *)pi,"updated",7) || !check(pi,"updated",&second) ||
            first==second) return 26;
        if (!absent(socket_path) || !enforcing()) return 27;
        puts("r800-wear51-property: area=PASS add=PASS update=PASS serial=PASS");
        return 0;
    }
    if (!strcmp(argv[1],"--read")) {
        if (getuid()!=2000 || getgid()!=2000 || !exact_domain("u:r:shell:s0") ||
            !regular_root(serial_path,1,4*1024*1024)) return 28;
        uint32_t serial=0;
        if (!check(__system_property_find(name),"updated",&serial)) return 29;
        puts("r800-wear51-property: separate-exec read=PASS");
        return 0;
    }
    return 30;
}
