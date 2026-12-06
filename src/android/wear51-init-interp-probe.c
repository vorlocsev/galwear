/* SPDX-License-Identifier: GPL-2.0-only
 * Synthetic ARM32 PIE; exercise the original bootstrap PT_INTERP, not Android init.
 */
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

static int exact(const char *path,const char *expected)
{
    char buf[128];
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    if (fd<0) return 0;
    ssize_t n=read(fd,buf,sizeof(buf)-1);
    if (close(fd) || n<=0 || n>=(ssize_t)sizeof(buf)-1) return 0;
    while (n && (buf[n-1]=='\n' || buf[n-1]=='\0')) --n;
    buf[n]=0;
    return !strcmp(buf,expected);
}

static int emit(int fd,const char *msg)
{
    char line[256];
    int n=snprintf(line,sizeof(line),"<6>%s\n",msg);
    return n<=0 || n>=(int)sizeof(line) || write(fd,line,(size_t)n)!=n;
}

static int verify_members(int logfd,char *manifest)
{
    char *save=NULL,previous[160]="";
    unsigned count=0,files=0;
    unsigned long long total=0;
    for (char *line=strtok_r(manifest,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
        char path[160],expected[96],actual[128],message[256],extra;
        unsigned long long size;
        unsigned mode;
        if (sscanf(line,"%159s %95s %llu %o %c",path,expected,&size,&mode,&extra)!=4 ||
            (strcmp(path,"/system") && strncmp(path,"/system/",8)) || strstr(path,"..") ||
            strcmp(previous,path)>=0 || ++count>256 || size>16ULL*1024*1024) return 1;
        struct stat st;
        ssize_t got=lgetxattr(path,"security.selinux",actual,sizeof(actual));
        if (got<=0 || got>=(ssize_t)sizeof(actual)) return 2;
        if (actual[got-1]=='\0') --got;
        actual[got]='\0';
        if (strcmp(actual,expected) || lstat(path,&st) || st.st_uid || st.st_gid ||
            (unsigned)(st.st_mode&07777)!=mode) return 3;
        if (size) {
            if (!S_ISREG(st.st_mode) || (unsigned long long)st.st_size!=size) return 4;
            int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
            if (fd<0) return 5;
            unsigned char buf[4096];
            ssize_t n;
            unsigned long long read_bytes=0;
            while ((n=read(fd,buf,sizeof(buf)))>0) {
                read_bytes+=(unsigned long long)n;
                if (read_bytes>size) { close(fd); return 6; }
            }
            if (close(fd) || n<0 || read_bytes!=size) return 7;
            ++files;
            total+=read_bytes;
            if (total>48ULL*1024*1024) return 8;
        } else if (!S_ISDIR(st.st_mode)) return 9;
        snprintf(message,sizeof(message),"r800-init-policy: path=%s label=PASS bytes=%llu",path,size);
        if (emit(logfd,message)) return 10;
        strcpy(previous,path);
    }
    if (!count || files<3 || !exact("/proc/self/attr/current","u:r:init:s0") ||
        !exact("/sys/fs/selinux/enforce","1")) return 11;
    char end[160];
    snprintf(end,sizeof(end),"r800-init-policy: PASS labels=%u files=%u bytes=%llu domain=init enforcing=1",count,files,total);
    return emit(logfd,end);
}

int main(int argc,char **argv)
{
    if (argc!=3 || strcmp(argv[1],"--bootstrap-interp-pid1") || getpid()!=1 ||
        getuid()!=0 || getgid()!=0 || sizeof(void *)!=4 ||
        !argv[2][0] || strlen(argv[2])>=16384) return 10;
    if (!exact("/proc/self/attr/current","u:r:init:s0") ||
        !exact("/sys/fs/selinux/enforce","1")) return 11;
    static const char context[]="u:object_r:kmsg_device:s0";
    if (lsetxattr("/dev/kmsg","security.selinux",context,sizeof(context),0)) return 20;
    char actual[128];
    struct stat st;
    if (lgetxattr("/dev/kmsg","security.selinux",actual,sizeof(actual))!=(ssize_t)sizeof(context) ||
        memcmp(actual,context,sizeof(context))) return 21;
    int logfd=open("/dev/kmsg",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    if (logfd<0 || fstat(logfd,&st) || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev)!=1 || minor(st.st_rdev)!=11) return 22;
    if (emit(logfd,"r800-wear51-transition: domain=u:r:init:s0 enforce=1") ||
        emit(logfd,"r800-wear51-transition: PASS diagnostic-only stock-init=not-started")) return 23;
    const char *paths[]={"/dev/null","/dev/urandom"};
    const char *labels[]={"u:object_r:null_device:s0","u:object_r:random_device:s0"};
    const unsigned minors[]={3,9};
    for (unsigned i=0;i<2;++i) {
        size_t len=strlen(labels[i])+1;
        if (lgetxattr(paths[i],"security.selinux",actual,sizeof(actual))!=(ssize_t)len ||
            memcmp(actual,labels[i],len)) return 24;
        int dev=open(paths[i],(i?O_RDONLY:O_RDWR)|O_NOFOLLOW|O_CLOEXEC);
        if (dev<0) return 25;
        int bad=fstat(dev,&st) || !S_ISCHR(st.st_mode) || major(st.st_rdev)!=1 ||
            minor(st.st_rdev)!=minors[i] || st.st_uid || st.st_gid || (st.st_mode&07777)!=0666;
        if (close(dev) || bad) return 26;
    }
    if (emit(logfd,"r800-init-interp: devices=verified null=1 urandom=1") ||
        verify_members(logfd,argv[2])) return 27;
    unsigned long base=getauxval(AT_BASE);
    if (!base || !getauxval(AT_PHDR) || !getauxval(AT_ENTRY)) return 12;
    FILE *maps=fopen("/proc/self/maps","r");
    if (!maps) return 13;
    unsigned base_match=0,linker_exec=0,libc_exec=0,count=0;
    char line[512];
    while (fgets(line,sizeof(line),maps)) {
        unsigned long start,end,offset;
        char perms[5],path[256];
        if (++count>1024 || !strchr(line,'\n')) { fclose(maps); return 14; }
        if (sscanf(line,"%lx-%lx %4s %lx %*s %*s %255s",
                   &start,&end,perms,&offset,path)!=5) continue;
        if (end<=start) { fclose(maps); return 15; }
        if (!strcmp(path,"/system/bin/bootstrap/linker")) {
            if (start==base && !offset) ++base_match;
            if (perms[2]=='x') ++linker_exec;
        }
        if (!strcmp(path,"/system/lib/bootstrap/libc.so") && perms[2]=='x') ++libc_exec;
    }
    int bad=ferror(maps);
    if (fclose(maps) || bad || base_match!=1 || !linker_exec || !libc_exec) return 16;
    if (emit(logfd,"r800-init-interp: PASS pid=1 arm32=1 at-base=1 linker-map=1 libc-map=1 domain=init enforcing=1")) return 30;
    const struct timespec delay={5,0};
    for (unsigned seq=1;seq!=0;) {
        if (nanosleep(&delay,NULL)) continue;
        if (!exact("/proc/self/attr/current","u:r:init:s0") ||
            !exact("/sys/fs/selinux/enforce","1")) return 31;
        char beat[100];
        snprintf(beat,sizeof(beat),"r800-readonly-init: heartbeat %08x",seq++);
        if (emit(logfd,beat)) return 32;
    }
    return 33;
}
