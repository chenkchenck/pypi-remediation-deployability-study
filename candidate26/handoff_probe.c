/* No networking, interpreter or untrusted input. Synthetic mount test only. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>
#define CHECK(e) do { if (!(e)) {fprintf(stderr,"line %d errno %d\n",__LINE__,errno); return 1;} } while(0)
static int denied(const char *name){
    int fd=open(name,O_WRONLY|O_CREAT|O_EXCL,0600);
    return fd==-1 && errno==EROFS;
}
static int match(const char *path,const char *text){
    int fd=open(path,O_RDONLY|O_NOFOLLOW);
    char buf[64];
    if(fd<0)return 0;
    ssize_t n=read(fd,buf,sizeof buf);
    return close(fd)==0 && n==(ssize_t)strlen(text) && !memcmp(buf,text,n);
}
int main(int argc,char **argv){
    CHECK(argc==2 && getuid()==65534 && getgid()==65534);
    CHECK(denied("/must-not-write"));
    if(!strcmp(argv[1],"target")){
        CHECK(access("/transfer",F_OK)==-1 && errno==ENOENT);
        puts("target: transfer absent, root read-only");
        return 0;
    }
    int first=!strcmp(argv[1],"private");
    CHECK(first || !strcmp(argv[1],"upstream"));
    CHECK(match("/transfer/control/context","synthetic-active"));
    CHECK(denied("/transfer/control/forbidden"));
    CHECK(denied("/transfer/in/forbidden"));
    const char *payload=first?"request":"receipt";
    int fd=open("/transfer/out/probe.pending",O_CREAT|O_WRONLY|O_EXCL,0600);
    CHECK(fd>=0 && write(fd,payload,7)==7 && fsync(fd)==0 && close(fd)==0);
    CHECK(link("/transfer/out/probe.pending","/transfer/out/probe")==0);
    CHECK(unlink("/transfer/out/probe.pending")==0);
    for(int i=0;i<500 && access("/transfer/in/probe",F_OK);i++)usleep(20000);
    CHECK(match("/transfer/in/probe",first?"receipt":"request"));
    CHECK(open("/transfer/in/probe",O_WRONLY)==-1 && errno==EROFS);
    printf("%s: peer readable, incoming/control/root read-only, outgoing linked\n",argv[1]);
    return 0;
}
