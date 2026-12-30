/* Test-only fault injector. Never linked into or loaded by the application. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static int hits;
static int matches(const char *path, const char *operation) {
    const char *target=getenv("CRX_TEST_TARGET"), *op=getenv("CRX_TEST_IO");
    return target && op && path && strcmp(op,operation)==0 && strcmp(path,target)==0;
}
static void fault(const char *path, const char *operation) {
    if(!matches(path,operation))return;
    int count=__sync_add_and_fetch(&hits,1);
    const char *limit=getenv("CRX_TEST_HIT");
    if(count<(limit?atoi(limit):1))return;
    const char *marker=getenv("CRX_TEST_MARKER");
    if(marker){int fd=syscall(SYS_openat,AT_FDCWD,marker,O_WRONLY|O_CREAT|O_EXCL,0600);
        if(fd>=0){const char *msg="fault reached\n";syscall(SYS_write,fd,msg,strlen(msg));syscall(SYS_close,fd);}}
    const char *action=getenv("CRX_TEST_ACTION");
    if(action && strcmp(action,"kill")==0)syscall(SYS_kill,getpid(),SIGKILL);
}
static int full(const char *path,const char *operation) {
    fault(path,operation);
    const char *action=getenv("CRX_TEST_ACTION");
    return matches(path,operation)&&action&&strcmp(action,"enospc")==0;
}
static void fdpath(int fd,char *buffer) {
    char name[64];snprintf(name,sizeof(name),"/proc/self/fd/%d",fd);
    ssize_t size=readlink(name,buffer,PATH_MAX-1);if(size<0)size=0;buffer[size]=0;
}
ssize_t pwrite64(int fd,const void *buffer,size_t size,off64_t offset) {
    static ssize_t(*original)(int,const void*,size_t,off64_t);if(!original)original=dlsym(RTLD_NEXT,"pwrite64");
    char path[PATH_MAX];fdpath(fd,path);if(full(path,"write")){errno=ENOSPC;return -1;}return original(fd,buffer,size,offset);
}
ssize_t pwrite(int fd,const void *buffer,size_t size,off_t offset) {
    static ssize_t(*original)(int,const void*,size_t,off_t);if(!original)original=dlsym(RTLD_NEXT,"pwrite");
    char path[PATH_MAX];fdpath(fd,path);if(full(path,"write")){errno=ENOSPC;return -1;}return original(fd,buffer,size,offset);
}
int rename(const char *old,const char *target) {
    static int(*original)(const char*,const char*);if(!original)original=dlsym(RTLD_NEXT,"rename");
    const char *when=getenv("CRX_TEST_WHEN");if(!when||strcmp(when,"after"))fault(target,"rename");
    int result=original(old,target);if(result==0&&when&&strcmp(when,"after")==0)fault(target,"rename");return result;
}

static void atpath(int dir,const char *target,char *buffer) {
    if(target[0]=='/'){snprintf(buffer,PATH_MAX,"%s",target);return;}
    char parent[PATH_MAX];
    if(dir==AT_FDCWD){if(!getcwd(parent,sizeof(parent)))parent[0]=0;}else fdpath(dir,parent);
    size_t used=strlen(parent);if(used+1+strlen(target)>=PATH_MAX){buffer[0]=0;return;}
    memcpy(buffer,parent,used);buffer[used]='/';strcpy(buffer+used+1,target);
}
int renameat(int olddir,const char *old,int newdir,const char *target) {
    static int(*original)(int,const char*,int,const char*);if(!original)original=dlsym(RTLD_NEXT,"renameat");
    char path[PATH_MAX];atpath(newdir,target,path);const char *when=getenv("CRX_TEST_WHEN");
    if(!when||strcmp(when,"after"))fault(path,"rename");
    int result=original(olddir,old,newdir,target);
    if(result==0&&when&&strcmp(when,"after")==0)fault(path,"rename");
    return result;
}
int renameat2(int olddir,const char *old,int newdir,const char *target,unsigned flags) {
    static int(*original)(int,const char*,int,const char*,unsigned);if(!original)original=dlsym(RTLD_NEXT,"renameat2");
    char path[PATH_MAX];atpath(newdir,target,path);const char *when=getenv("CRX_TEST_WHEN");
    if(!when||strcmp(when,"after"))fault(path,"rename");
    int result=original(olddir,old,newdir,target,flags);
    if(result==0&&when&&strcmp(when,"after")==0)fault(path,"rename");
    return result;
}
