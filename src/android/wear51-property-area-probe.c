/* SPDX-License-Identifier: Apache-2.0
 * Diagnostic ARM32 Bionic property-area client/writer for isolated virt.
 * No property_service emulation, no device installation or flash path.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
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
/* This experiment is limited to the exact donor serializer result. */
#define AREA_CONTEXTS 393U
#define INFO_BYTES 105468
static int area_label(const char *path,const char *context,int set) {
    char actual[256];
    size_t len=strlen(context)+1;
    return len<=sizeof(actual) &&
        (!set || !lsetxattr(path,"security.selinux",context,len,0)) &&
        lgetxattr(path,"security.selinux",actual,sizeof(actual))==(ssize_t)len &&
        !memcmp(actual,context,len);
}
static int area_fscreate(const char *context) {
    int fd=open("/proc/self/attr/fscreate",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 0;
    size_t len=strlen(context)+1;
    ssize_t n=write(fd,context,len);
    int rc=close(fd);
    if (rc || n!=(ssize_t)len) return 0;
    char actual[256];
    fd=open("/proc/self/attr/fscreate",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 0;
    n=read(fd,actual,sizeof(actual));
    rc=close(fd);
    if (rc) return 0;
    if (!*context) return n==0 || (n==1 && !actual[0]);
    return (n==(ssize_t)len && !memcmp(actual,context,len)) ||
           (n==(ssize_t)(len-1) && !memcmp(actual,context,len-1));
}
static int area_copy_info(void) {
    struct stat st;
    if (!absent(area) || !area_label("/dev","u:object_r:device:s0",1) ||
        !area_fscreate("u:object_r:properties_device:s0") ||
        mkdir(area,0711) || !area_label(area,"u:object_r:properties_device:s0",0) ||
        !area_fscreate("u:object_r:device:s0")) return 1;
    int in=open("/galwear-property-info",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (in<0 || fstat(in,&st) || !S_ISREG(st.st_mode) || st.st_size!=INFO_BYTES) return 2;
    int out=open(info,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0444);
    if (out<0 || !area_label(info,"u:object_r:device:s0",0)) return 3;
    char buf[4096];
    size_t total=0;
    ssize_t n;
    while ((n=read(in,buf,sizeof(buf)))>0) {
        total+=(size_t)n;
        if (total>INFO_BYTES || write(out,buf,(size_t)n)!=n) return 4;
    }
    if (n<0 || total!=INFO_BYTES || close(in) || close(out) ||
        !area_label(info,"u:object_r:property_info:s0",1) || !safe_area()) return 5;
    return 0;
}
static int area_info_matches(void) {
    int a=open("/galwear-property-info",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    int b=open(info,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    int ok=a>=0 && b>=0;
    char x[4096],y[4096];
    size_t total=0;
    while (ok) {
        ssize_t n=read(a,x,sizeof(x)),m=read(b,y,sizeof(y));
        if (n<0 || m!=n || memcmp(x,y,(size_t)n)) { ok=0; break; }
        if (!n) break;
        total+=(size_t)n;
        if (total>INFO_BYTES) { ok=0; break; }
    }
    if (a>=0 && close(a)) ok=0;
    if (b>=0 && close(b)) ok=0;
    return ok && total==INFO_BYTES;
}
static int area_inventory(unsigned *count) {
    DIR *dir=opendir(area);
    if (!dir) return 1;
    struct dirent *entry;
    int serial_seen=0,debug_seen=0,info_seen=0;
    *count=0;
    int rc=0;
    for (;;) {
        errno=0;
        entry=readdir(dir);
        if (!entry) { if (errno) rc=2; break; }
        const char *namepart=entry->d_name;
        if (!strcmp(namepart,".") || !strcmp(namepart,"..")) continue;
        char path[512];
        int n=snprintf(path,sizeof(path),"%s/%s",area,namepart);
        struct stat st;
        if (n<=0 || n>=(int)sizeof(path) || lstat(path,&st) || !S_ISREG(st.st_mode) ||
            st.st_uid!=0 || st.st_gid!=0 || (st.st_mode&07777)!=0444 || st.st_nlink!=1) { rc=3; break; }
        if (!strcmp(namepart,"property_info")) {
            if (++info_seen!=1 || st.st_size!=INFO_BYTES ||
                !area_label(path,"u:object_r:property_info:s0",0)) { rc=4; break; }
            continue;
        }
        const char *context=namepart;
        if (!strcmp(namepart,"properties_serial")) {
            context="u:object_r:properties_serial:s0";
            if (++serial_seen!=1) { rc=5; break; }
        } else {
            const char prefix[]="u:object_r:";
            size_t len=strlen(namepart);
            if (len<=sizeof(prefix)+2 || strncmp(namepart,prefix,sizeof(prefix)-1) ||
                strcmp(namepart+len-3,":s0")) { rc=6; break; }
            for (size_t j=sizeof(prefix)-1;j<len-3;++j) {
                unsigned char c=(unsigned char)namepart[j];
                if (!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_')) { rc=6; break; }
            }
            if (rc) break;
            if (++*count>AREA_CONTEXTS) { rc=7; break; }
            if (!strcmp(namepart,"u:object_r:debug_prop:s0")) ++debug_seen;
        }
        if ((st.st_size!=128*1024 && st.st_size!=1024*1024) ||
            !area_label(path,context,0)) { rc=8; break; }
    }
    if (closedir(dir) || rc || *count!=AREA_CONTEXTS || serial_seen!=1 ||
        debug_seen!=1 || info_seen!=1) return rc?rc:9;
    return 0;
}
static int area_test(int fd) {
    if (!exact_domain("u:r:init:s0") || !enforcing() || !absent(serial_path) ||
        !absent(socket_path)) return 1;
    umask(0);
    int rc=area_copy_info();
    if (rc) { dprintf(fd,"<6>r800-property-area: FAIL stage=storage code=%d errno=%d\n",rc,errno); return 2; }
    area_init_fn init=(area_init_fn)dlsym(RTLD_DEFAULT,"__system_property_area_init");
    if (!init) return 3;
    errno=0;
    rc=init();
    int saved=errno;
    /* Restore the default creation context regardless of the libc result. */
    int reset=area_fscreate("");
    dprintf(fd,"<6>r800-property-area-call: rc=%d errno=%d fscreate-reset=%d\n",rc,saved,reset);
    if (rc || !reset) return 4;
    unsigned count=0;
    rc=area_inventory(&count);
    if (rc) { dprintf(fd,"<6>r800-property-area: FAIL stage=inventory code=%d count=%u\n",rc,count); return 5; }
    if (!safe_area() || !area_info_matches() || !enforcing() || !exact_domain("u:r:init:s0") ||
        __system_property_find(name)) return 6;
    const char marker[]="<6>r800-property-area: PASS contexts=393 serial=1 labels=1 probe=absent socket=absent\n";
    if (write(fd,marker,sizeof(marker)-1)!=(ssize_t)(sizeof(marker)-1)) return 7;
    return 0;
}

/* Fresh exec readers must map the actual shared area through original libc.
 * A child exit code alone is accepted only for its explicitly selected phase. */
static pid_t lifecycle_spawn(unsigned phase) {
    static const char *args[]={"--lifecycle-absent","--lifecycle-ready","--lifecycle-updated",
                               "--wait-timeout","--wait-change","--property-socket-client",
                               "--property-protocol-allow","--property-protocol-reject"};
    if (phase>7) return -1;
    pid_t pid=fork();
    if (pid<0) return -1;
    if (!pid) {
        int input=open("/dev/null",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
        if (input<0) _exit(80);
        for (int i=0;i<3;++i)
            if (dup2(input,i)<0 || fcntl(i,F_SETFD,0)<0) _exit(80);
        if (input>2 && close(input)) _exit(80);
        const char context[]="u:r:shell:s0";
        int attr=open("/proc/self/attr/exec",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
        if (attr<0 || write(attr,context,sizeof(context))!=(ssize_t)sizeof(context) ||
            close(attr) || setgroups(0,NULL) || setgid(2000) || setuid(2000)) _exit(83);
        char *const argv[]={"/system/bin/property-area-probe",(char *)args[phase],NULL};
        char *const env[]={"ANDROID_ROOT=/system","ANDROID_RUNTIME_ROOT=/apex/com.android.runtime",NULL};
        execve(argv[0],argv,env);
        _exit(81);
    }
    return pid;
}

static int lifecycle_reader(int fd,unsigned phase) {
    if (phase>2) return 1;
    pid_t pid=lifecycle_spawn(phase);
    if (pid<0) return 2;
    int status;
    if (waitpid(pid,&status,0)!=pid || !WIFEXITED(status)) return 3;
    int code=WEXITSTATUS(status);
    if (dprintf(fd,"<6>r800-property-lifecycle-reader: phase=%u exit=%d\n",phase,code)<0) return 4;
    return code==(int)(90+phase)?0:5;
}

static int lifecycle_test(int fd) {
    add_fn add=(add_fn)dlsym(RTLD_DEFAULT,"__system_property_add");
    update_fn update=(update_fn)dlsym(RTLD_DEFAULT,"__system_property_update");
    if (!add || !update || !safe_area() || !enforcing() ||
        !exact_domain("u:r:init:s0") || __system_property_find(name)) return 1;
    if (lifecycle_reader(fd,0)) return 2;
    if (add(name,sizeof(name)-1,"ready",5)) return 3;
    const prop_info *pi=__system_property_find(name);
    uint32_t first=0,second=0;
    if (!check(pi,"ready",&first)) return 4;
    if (lifecycle_reader(fd,1)) return 5;
    if (update((prop_info *)pi,"updated",7) ||
        !check(__system_property_find(name),"updated",&second) || first==second) return 6;
    if (lifecycle_reader(fd,2)) return 7;
    unsigned count=0;
    if (area_inventory(&count) || !area_info_matches() || !safe_area() ||
        !enforcing() || !exact_domain("u:r:init:s0")) return 8;
    if (dprintf(fd,"<6>r800-property-lifecycle: PASS add=1 update=1 serial-before=%u serial-after=%u readers=3 labels=1 socket=absent\n",
                first,second)<0) return 9;
    return 0;
}

static int lifecycle_read_mode(unsigned phase) {
    if (getppid()!=1 || getuid()!=2000 || getgid()!=2000 ||
        !exact_domain("u:r:shell:s0") || linkage_only()) return 32;
    const prop_info *pi=__system_property_find(name);
    if (phase==0) return pi?55:90;
    uint32_t serial=0;
    if (!check(pi,phase==1?"ready":"updated",&serial)) return 56;
    return (int)(90+phase);
}

/* The wait controls use independent execs and the public Bionic API.
 * The positive reader must observe the old value before calling wait,
 * spend measurable time in the call, and read the matching new serial. */
static int wait_read_mode(int change) {
    if (getppid()!=1 || getuid()!=2000 || getgid()!=2000 ||
        !exact_domain("u:r:shell:s0") || linkage_only()) return 32;
    const prop_info *pi=__system_property_find(name);
    uint32_t old=0,current=0,reported=0;
    if (!check(pi,"updated",&old)) return 57;
    const struct timespec timeout=change?(struct timespec){4,0}:(struct timespec){0,200000000};
    struct timespec start,end;
    if (clock_gettime(CLOCK_MONOTONIC,&start)) return 58;
    int changed=__system_property_wait(pi,old,&reported,&timeout);
    if (clock_gettime(CLOCK_MONOTONIC,&end)) return 58;
    int64_t elapsed=(int64_t)(end.tv_sec-start.tv_sec)*1000000000+
        (int64_t)end.tv_nsec-start.tv_nsec;
    if (elapsed<100000000 || elapsed>4500000000LL) return 59;
    if (!change) {
        if (changed || !check(pi,"updated",&current) || current!=old ||
            elapsed<180000000) return 60;
        return 93;
    }
    if (!changed || reported==old || !check(pi,"notified",&current) ||
        current!=reported) return 61;
    return 94;
}

static int wait_child_result(int fd,pid_t pid,int change) {
    int status;
    if (pid<0 || waitpid(pid,&status,0)!=pid || !WIFEXITED(status)) return 1;
    int code=WEXITSTATUS(status);
    if (dprintf(fd,"<6>r800-property-wait-reader: phase=%s exit=%d\n",
                change?"change":"timeout",code)<0) return 2;
    return code==(change?94:93)?0:3;
}
static int property_wait_test(int fd) {
    update_fn update=(update_fn)dlsym(RTLD_DEFAULT,"__system_property_update");
    const prop_info *pi=__system_property_find(name);
    uint32_t before=0,after=0;
    if (!update || !check(pi,"updated",&before) || !enforcing() ||
        !exact_domain("u:r:init:s0") || !safe_area()) return 1;
    if (wait_child_result(fd,lifecycle_spawn(3),0)) return 2;
    if (!check(pi,"updated",&after) || after!=before) return 3;
    pid_t pid=lifecycle_spawn(4);
    if (pid<0) return 4;
    struct timespec delay={1,0},remaining;
    while (nanosleep(&delay,&remaining)) {
        if (errno!=EINTR) return 5;
        delay=remaining;
    }
    int status;
    /* Early exit is not a successful wait. No writes in the timeout control. */
    if (waitpid(pid,&status,WNOHANG)!=0) return 6;
    if (update((prop_info *)pi,"notified",8) ||
        !check(pi,"notified",&after) || after==before) return 7;
    if (dprintf(fd,"<6>r800-property-wait: update-issued old=%u new=%u\n",before,after)<0) return 8;
    if (wait_child_result(fd,pid,1)) return 9;
    unsigned count=0;
    if (area_inventory(&count) || !area_info_matches() || !safe_area() ||
        !enforcing() || !exact_domain("u:r:init:s0")) return 10;
    if (dprintf(fd,"<6>r800-property-wait: PASS timeout=1 changed=1 serial-before=%u serial-after=%u readers=2 labels=1 socket=absent\n",
                before,after)<0) return 11;
    return 0;
}

/* Transport-only control: no property protocol, no request processing,
 * no impersonation of the original property-service implementation. */
static int socket_peer(int fd,pid_t pid,uid_t uid,gid_t gid,const char *label) {
    struct ucred cred;
    socklen_t len=sizeof(cred);
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cred,&len) ||
        (size_t)len!=sizeof(cred) || cred.pid!=pid || cred.uid!=uid || cred.gid!=gid) return 0;
    char actual[256];
    len=sizeof(actual);
    if (getsockopt(fd,SOL_SOCKET,SO_PEERSEC,actual,&len)) return 0;
    /* Android ARM32 socklen_t is signed. Reject invalid lengths before
     * accessing the returned security context, including negative values. */
    size_t actual_len=(size_t)len;
    size_t expected=strlen(label);
    if (!actual_len || actual_len>sizeof(actual) || !expected || expected>=sizeof(actual)) return 0;
    return (actual_len==expected || (actual_len==expected+1 && actual[expected]==0)) &&
        !memcmp(actual,label,expected);
}
static struct sockaddr_un property_socket_addr(void) {
    struct sockaddr_un addr={.sun_family=AF_UNIX};
    memcpy(addr.sun_path,socket_path,sizeof(socket_path));
    return addr;
}
static int property_socket_client(void) {
    if (getppid()!=1 || getuid()!=2000 || getgid()!=2000 ||
        !exact_domain("u:r:shell:s0") || linkage_only()) return 32;
    int s=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if (s<0) return 70;
    struct sockaddr_un addr=property_socket_addr();
    if (connect(s,(struct sockaddr *)&addr,sizeof(addr))) return 71;
    if (!socket_peer(s,1,0,0,"u:r:init:s0") || close(s)) return 72;
    return 95;
}
static int property_socket_test(int fd) {
    uint32_t before=0,after=0;
    const prop_info *pi=__system_property_find(name);
    struct stat st;
    if (!check(pi,"notified",&before) || !safe_area() || !enforcing() ||
        !exact_domain("u:r:init:s0") ||
        lstat("/dev/socket",&st) || !S_ISDIR(st.st_mode) ||
        st.st_uid!=0 || st.st_gid!=0 || (st.st_mode&07777)!=0755 ||
        !area_label("/dev/socket","u:object_r:socket_device:s0",1)) return 1;
    int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (listener<0) return 2;
    struct sockaddr_un addr=property_socket_addr();
    if (!area_fscreate("u:object_r:property_socket:s0")) return 3;
    int rc=bind(listener,(struct sockaddr *)&addr,sizeof(addr));
    int saved=errno;
    int reset=area_fscreate("");
    if (rc || !reset) {
        dprintf(fd,"<6>r800-property-socket: FAIL stage=bind errno=%d reset=%d\n",saved,reset);
        return 4;
    }
    if (chmod(socket_path,0666) || lstat(socket_path,&st) ||
        !S_ISSOCK(st.st_mode) || st.st_uid!=0 || st.st_gid!=0 ||
        (st.st_mode&07777)!=0666 ||
        !area_label(socket_path,"u:object_r:property_socket:s0",0) ||
        listen(listener,8)) return 5;
    const char ready[]="<6>r800-property-socket: listen=PASS mode=0666 uid=0 gid=0 label=property_socket reset=1\n";
    if (write(fd,ready,sizeof(ready)-1)!=(ssize_t)(sizeof(ready)-1)) return 6;
    pid_t pid=lifecycle_spawn(5);
    if (pid<0) return 7;
    struct pollfd poller={.fd=listener,.events=POLLIN};
    if (poll(&poller,1,3000)!=1 || !(poller.revents&POLLIN)) return 8;
    int peer=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    if (peer<0 || !socket_peer(peer,pid,2000,2000,"u:r:shell:s0") ||
        close(peer)) return 9;
    int status;
    if (waitpid(pid,&status,0)!=pid || !WIFEXITED(status)) return 10;
    if (dprintf(fd,"<6>r800-property-socket: peer=PASS uid=2000 gid=2000 domain=shell child-exit=%d\n",
                WEXITSTATUS(status))<0 || WEXITSTATUS(status)!=95) return 11;
    if (close(listener) || unlink(socket_path) || !absent(socket_path) ||
        !check(pi,"notified",&after) || after!=before || !safe_area() ||
        !enforcing() || !exact_domain("u:r:init:s0")) return 12;
    const char done[]="<6>r800-property-socket: PASS connect=1 peercred=1 peersec=1 cleanup=1 property-unchanged=1 protocol=not-tested\n";
    if (write(fd,done,sizeof(done)-1)!=(ssize_t)(sizeof(done)-1)) return 13;
    return 0;
}

/* The following bounded fixture implements only two known test frames.
 * It is NOT the Android Property Service or a general authorization server.
 * The host independently gates this boot on the original shell/debug_prop
 * set rule. All other property names and values fail closed. */
static int protocol_client(int reject) {
    if (getppid()!=1 || getuid()!=2000 || getgid()!=2000 ||
        !exact_domain("u:r:shell:s0") || linkage_only()) return 32;
    Dl_info provider;
    void *symbol=dlsym(RTLD_DEFAULT,"__system_property_set");
    if (!symbol || !dladdr(symbol,&provider) || !provider.dli_fname ||
        strcmp(provider.dli_fname,"/apex/com.android.runtime/lib/bionic/libc.so")) return 73;
    char version[PROP_VALUE_MAX];
    if (__system_property_get("ro.property_service.version",version)!=1 ||
        strcmp(version,"2")) return 74;
    int (*set)(const char *,const char *)=(int (*)(const char *,const char *))symbol;
    int rc=set(name,reject?"fixture-reject":"protocol-ok");
    uint32_t serial=0;
    if (rc!=(reject?-1:0) ||
        !check(__system_property_find(name),"protocol-ok",&serial)) return 75;
    return reject?97:96;
}
static int protocol_recv(int fd,void *buf,size_t len) {
    unsigned char *p=buf;
    while (len) {
        struct pollfd ready={.fd=fd,.events=POLLIN};
        if (poll(&ready,1,1000)!=1 || !(ready.revents&POLLIN)) return 0;
        ssize_t n=recv(fd,p,len,0);
        if (n<=0) return 0;
        p+=n;
        len-=(size_t)n;
    }
    return 1;
}
static int protocol_string(int fd,const char *expected) {
    uint32_t size=0;
    char text[64];
    size_t n=strlen(expected);
    return n<sizeof(text) && protocol_recv(fd,&size,sizeof(size)) &&
        size==n && protocol_recv(fd,text,size) && !memcmp(text,expected,n);
}
static int protocol_test(int fd) {
    add_fn add=(add_fn)dlsym(RTLD_DEFAULT,"__system_property_add");
    update_fn update=(update_fn)dlsym(RTLD_DEFAULT,"__system_property_update");
    const prop_info *pi=__system_property_find(name);
    static const char version_name[]="ro.property_service.version";
    uint32_t before=0,after=0,unchanged=0;
    if (!add || !update || !check(pi,"notified",&before) || !safe_area() ||
        !enforcing() || !exact_domain("u:r:init:s0") ||
        __system_property_find(version_name) ||
        add(version_name,sizeof(version_name)-1,"2",1)) return 1;
    struct stat st;
    if (!area_label("/dev/socket","u:object_r:socket_device:s0",0)) return 2;
    int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (listener<0 || !area_fscreate("u:object_r:property_socket:s0")) return 3;
    struct sockaddr_un addr=property_socket_addr();
    int rc=bind(listener,(struct sockaddr *)&addr,sizeof(addr));
    int reset=area_fscreate("");
    if (rc || !reset || chmod(socket_path,0666) || lstat(socket_path,&st) ||
        !S_ISSOCK(st.st_mode) || st.st_uid!=0 || st.st_gid!=0 ||
        (st.st_mode&07777)!=0666 ||
        !area_label(socket_path,"u:object_r:property_socket:s0",0) ||
        listen(listener,8)) return 4;
    for (unsigned phase=0;phase<2;++phase) {
        pid_t pid=lifecycle_spawn(6+phase);
        if (pid<0) return 5;
        struct pollfd ready={.fd=listener,.events=POLLIN};
        if (poll(&ready,1,3000)!=1 || !(ready.revents&POLLIN)) return 6;
        int peer=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
        uint32_t cmd=0;
        if (peer<0 || !socket_peer(peer,pid,2000,2000,"u:r:shell:s0") ||
            !protocol_recv(peer,&cmd,sizeof(cmd)) || cmd!=0x00020001U ||
            !protocol_string(peer,name) ||
            !protocol_string(peer,phase?"fixture-reject":"protocol-ok")) return 7;
        /* The second, explicitly rejected fixture value must not mutate
         * the property. Status 0x14 is the v2 invalid-value response. */
        uint32_t response=phase?0x14U:0U;
        if (!phase && (update((prop_info *)pi,"protocol-ok",11) ||
            !check(pi,"protocol-ok",&after) || after==before)) return 8;
        if (send(peer,&response,sizeof(response),MSG_NOSIGNAL)!=(ssize_t)sizeof(response) ||
            close(peer)) return 9;
        int status;
        if (waitpid(pid,&status,0)!=pid || !WIFEXITED(status) ||
            WEXITSTATUS(status)!=(int)(96+phase)) return 10;
        if (!check(pi,"protocol-ok",&unchanged) || unchanged!=after) return 11;
        if (dprintf(fd,"<6>r800-property-protocol: phase=%s cmd=131073 status=%u child-exit=%d\n",
                    phase?"reject":"allow",response,WEXITSTATUS(status))<0) return 12;
    }
    unsigned count=0;
    if (close(listener) || unlink(socket_path) || !safe_area() ||
        area_inventory(&count) || !area_info_matches() || !enforcing() ||
        !exact_domain("u:r:init:s0") || !check(pi,"protocol-ok",&unchanged) ||
        unchanged!=after) return 13;
    if (dprintf(fd,"<6>r800-property-protocol: PASS version=2 serial-before=%u serial-after=%u reject-unchanged=1 cleanup=1 fixture=1\n",
                before,after)<0) return 14;
    return 0;
}

static int writer_entry(int initialize_area) {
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
    if (initialize_area) {
        int rc=area_test(fd);
        if (rc) {
            dprintf(fd,"<6>r800-property-area: FAIL exit=%d\n",rc);
            return 60+rc;
        }
    }
    if (initialize_area>=2) {
        int rc=lifecycle_test(fd);
        if (rc) {
            dprintf(fd,"<6>r800-property-lifecycle: FAIL exit=%d\n",rc);
            return 100+rc;
        }
    }
    if (initialize_area>=3) {
        int rc=property_wait_test(fd);
        if (rc) {
            dprintf(fd,"<6>r800-property-wait: FAIL exit=%d\n",rc);
            return 120+rc;
        }
    }
    if (initialize_area>=4) {
        int rc=property_socket_test(fd);
        if (rc) {
            dprintf(fd,"<6>r800-property-socket: FAIL exit=%d errno=%d\n",rc,errno);
            return 140+rc;
        }
    }
    if (initialize_area==5) {
        int rc=protocol_test(fd);
        if (rc) {
            dprintf(fd,"<6>r800-property-protocol: FAIL exit=%d errno=%d\n",rc,errno);
            return 160+rc;
        }
    }
    const struct timespec delay={5,0};
    for (unsigned seq=1;seq!=0;){
        if (nanosleep(&delay,NULL)) continue;
        if (!enforcing() || !exact_domain("u:r:init:s0") ||
            (initialize_area ? !regular_root(serial_path,1,1024*1024) : !absent(serial_path)) ||
            !absent(socket_path)) return 47;
        char beat[100];
        int n=snprintf(beat,sizeof(beat),"<6>r800-readonly-init: heartbeat %08x\n",seq++);
        if (n<=0 || n>=(int)sizeof(beat) || write(fd,beat,(size_t)n)!=n) return 48;
    }
    return 49;
}

int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"--writer-entry")) return writer_entry(0);
    if (argc==2 && !strcmp(argv[1],"--writer-area")) return writer_entry(1);
    if (argc==2 && !strcmp(argv[1],"--writer-lifecycle")) return writer_entry(2);
    if (argc==2 && !strcmp(argv[1],"--writer-wait")) return writer_entry(3);
    if (argc==2 && !strcmp(argv[1],"--writer-socket")) return writer_entry(4);
    if (argc==2 && !strcmp(argv[1],"--writer-protocol")) return writer_entry(5);
    if (argc==2 && !strcmp(argv[1],"--property-protocol-allow")) return protocol_client(0);
    if (argc==2 && !strcmp(argv[1],"--property-protocol-reject")) return protocol_client(1);
    if (argc==2 && !strcmp(argv[1],"--property-socket-client")) return property_socket_client();
    if (argc==2 && !strcmp(argv[1],"--wait-timeout")) return wait_read_mode(0);
    if (argc==2 && !strcmp(argv[1],"--wait-change")) return wait_read_mode(1);
    if (argc==2 && !strcmp(argv[1],"--lifecycle-absent")) return lifecycle_read_mode(0);
    if (argc==2 && !strcmp(argv[1],"--lifecycle-ready")) return lifecycle_read_mode(1);
    if (argc==2 && !strcmp(argv[1],"--lifecycle-updated")) return lifecycle_read_mode(2);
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
