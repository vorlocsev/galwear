/* SPDX-License-Identifier: GPL-2.0-only
 * Independent non-release diagnostic: original ServiceManager in the
 * isolated generic COMPAT VM, deliberately no Android SELinux policy.
 * Never install on a watch or report a production service-manager boot.
 */
#define _GNU_SOURCE
#include "binder-userspace-uapi.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { MAP_BYTES=65536, PING_CODE=0x5f504e47 };
_Static_assert(sizeof(struct binder_transaction_data)==64,"Binder v8 ABI");
_Static_assert(sizeof(struct binder_write_read)==48,"Binder v8 ABI");

/* Return only independently observed kernel outcomes. Never register or
 * imitate a context manager. A bounded parent watchdog handles blocking. */
static int ping(void)
{
    int fd=open("/dev/binder",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    struct binder_version v={-1};
    if(fd<0 || ioctl(fd,BINDER_VERSION,&v) || v.protocol_version!=8)
        return 3;
    void *map=mmap(NULL,MAP_BYTES,PROT_READ,MAP_PRIVATE,fd,0);
    if(map==MAP_FAILED)
        return 3;
    struct binder_transaction_data tx={.target.handle=0,.code=PING_CODE};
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
            if(cmd==BR_DEAD_REPLY){
                result=1;
                goto done;
            }
            if(cmd==BR_REPLY && wr.read_consumed-p>=sizeof(tx)){
                memcpy(&tx,buf+p,sizeof(tx));
                /* BBinder PING returns an empty reply with no status flag.
                 * Closing the fd releases all outstanding buffers. */
                if(!(tx.flags&(TF_STATUS_CODE|TF_ONE_WAY)) && tx.data_size==0 &&
                   tx.offsets_size==0)
                    result=0;
                goto done;
            }
            goto done;
        }
    }
done:
    munmap(map,MAP_BYTES);
    close(fd);
    return result;
}

static int bounded_ping(void)
{
    pid_t pid=fork();
    if(pid==0)
        _exit(ping());
    if(pid<0)
        return 3;
    for(int i=0;i<40;i++){
        int status;
        pid_t w=waitpid(pid,&status,WNOHANG);
        if(w==pid)
            return WIFEXITED(status)?WEXITSTATUS(status):3;
        if(w<0)
            return 3;
        usleep(100000);
    }
    kill(pid,SIGKILL);
    waitpid(pid,NULL,0);
    return 2;
}

/* Android ServiceManager uses android::base::KernelLogger. Give only the
 * isolated guest's system group write access to the actual kernel log
 * device, and prove that the same unprivileged identity can emit a record.
 * No host device, no synthetic logd and no changes to the service ELF. */
static int guest_kmsg_probe(void)
{
    struct stat st;
    if(lstat("/dev/kmsg",&st)||!S_ISCHR(st.st_mode)||
       major(st.st_rdev)!=1||minor(st.st_rdev)!=11||
       chown("/dev/kmsg",0,1000)||chmod("/dev/kmsg",0620))
        return -1;
    pid_t pid=fork();
    if(pid==0){
        if(setgroups(0,NULL)||setgid(1000)||setuid(1000))
            _exit(1);
        int fd=open("/dev/kmsg",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
        const char message[]="<5>galwear-sm-kmsg: uid=1000 write=PASS\n";
        if(fd<0||write(fd,message,sizeof(message)-1)!=(ssize_t)(sizeof(message)-1)||close(fd))
            _exit(2);
        _exit(0);
    }
    int status;
    if(pid<0||waitpid(pid,&status,0)!=pid||!WIFEXITED(status)||WEXITSTATUS(status))
        return -1;
    return 0;
}

static int event_loop_probe(void)
{
    int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    int ep=epoll_create1(EPOLL_CLOEXEC);
    if(fd<0||ep<0)
        return -1;
    struct epoll_event event={.events=EPOLLIN,.data.u64=0x4757};
    uint64_t value=1,received=0;
    if(epoll_ctl(ep,EPOLL_CTL_ADD,fd,&event) ||
       write(fd,&value,sizeof(value))!=(ssize_t)sizeof(value) ||
       epoll_wait(ep,&event,1,1000)!=1 || event.data.u64!=0x4757 ||
       !(event.events&EPOLLIN) ||
       read(fd,&received,sizeof(received))!=(ssize_t)sizeof(received) || received!=value)
        return -1;
    return close(ep)||close(fd)?-1:0;
}

static int explicit_linker_mode(void)
{
    char cmdline[1024]={0};
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)
        return -1;
    ssize_t n=read(fd,cmdline,sizeof(cmdline)-1);
    if(close(fd)||n<=0||n>=(ssize_t)(sizeof(cmdline)-1))
        return -1;
    const char *token=" galwear.sm_explicit_linker=1";
    char *p=strstr(cmdline,token);
    if(!p)
        return 0;
    p+=strlen(token);
    return (*p=='\n'||*p=='\0'||*p==' ')?1:-1;
}

int main(void)
{
    if(getpid()!=1 || setvbuf(stdout,NULL,_IONBF,0))
        return 1;
    puts("r800-readonly-init: NON-RELEASE smoke image; no eMMC mount, no Wear OS handover");
    if(mount("devtmpfs","/dev","devtmpfs",MS_NOSUID|MS_NOEXEC,NULL) ||
       mount("proc","/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) ||
       mount("sysfs","/sys","sysfs",MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) ||
       chmod("/dev/binder",0666))
        return 2;
    struct rlimit core={0,0};
    if(setrlimit(RLIMIT_CORE,&core))
        return 3;
    puts("r800-sm: guest binder=ready selinux-policy=not-loaded");
    if(guest_kmsg_probe()){
        perror("r800-sm: guest kmsg probe");
        return 12;
    }
    if(event_loop_probe()){
        perror("r800-sm: event loop");
        return 11;
    }
    puts("r800-sm: eventfd epoll roundtrip=PASS");
    int before=bounded_ping();
    printf("r800-sm: prelaunch ping=%d\n",before);
    if(before!=1)
        return 4;
    int explicit=explicit_linker_mode();
    if(explicit<0)
        return 10;
    if(explicit)
        puts("r800-sm: launch mode=explicit-apex-linker");
    puts("r800-sm: original servicemanager begin uid=1000 gid=1000");
    pid_t pid=fork();
    if(pid==0){
        if(setgroups(0,NULL)||setgid(1000)||setuid(1000))
            _exit(126);
        char *const argv[]={"/system/bin/servicemanager",NULL};
        char *const env[]={"ANDROID_ROOT=/system","ANDROID_DATA=/data",
            "ANDROID_RUNTIME_ROOT=/apex/com.android.runtime","ANDROID_LOG_TAGS=*:v",NULL};
        char *const via_linker[]={"/apex/com.android.runtime/bin/linker",
            "/system/bin/servicemanager",NULL};
        if(explicit)
            execve(via_linker[0],via_linker,env);
        else
            execve(argv[0],argv,env);
        perror("r800-sm: exec");
        _exit(127);
    }
    if(pid<0)
        return 5;
    int status=0,live=1,answer=3;
    for(int i=0;i<5;i++){
        usleep(300000);
        pid_t w=waitpid(pid,&status,WNOHANG);
        if(w==pid){
            live=0;
            break;
        }
        if(w<0)
            return 6;
        answer=bounded_ping();
        printf("r800-sm: postlaunch ping=%d\n",answer);
        w=waitpid(pid,&status,WNOHANG);
        if(w==pid){
            live=0;
            break;
        }
        if(w<0)
            return 7;
        if(answer==0)
            break;
    }
    if(live){
        puts("r800-sm: child alive at observation");
        if(kill(pid,SIGKILL)||waitpid(pid,&status,0)!=pid)
            return 8;
        puts("r800-sm: child stopped by diagnostic");
    }else if(WIFEXITED(status)){
        printf("r800-sm: child exit=%d\n",WEXITSTATUS(status));
    }else if(WIFSIGNALED(status)){
        printf("r800-sm: child signal=%d\n",WTERMSIG(status));
    }else{
        return 9;
    }
    puts("r800-sm: observation complete");
    const struct timespec delay={5,0};
    for(unsigned int seq=0;;)
        if(!nanosleep(&delay,NULL)&&seq!=0xffffffffU)
            printf("r800-readonly-init: heartbeat %08x\n",++seq);
}
