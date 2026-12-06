/* SPDX-License-Identifier: GPL-2.0-only
 * Synthetic ARM32 PIE; exercise the original bootstrap PT_INTERP, not Android init.
 */
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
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

int main(int argc,char **argv)
{
    if (argc!=2 || strcmp(argv[1],"--bootstrap-interp-only") || getpid()<=1 ||
        sizeof(void *)!=4) return 10;
    if (!exact("/proc/self/attr/current","u:r:init:s0") ||
        !exact("/sys/fs/selinux/enforce","1")) return 11;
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
    static const char marker[]="bootstrap-pt-interp: PASS arm32=1 at-base=1 linker-map=1 libc-map=1 domain=init enforcing=1\n";
    return write(STDOUT_FILENO,marker,sizeof(marker)-1)!=(ssize_t)(sizeof(marker)-1);
}
