/* Single fixed fixture object in a fresh private directory. Links expire on close. */
#include <stdio.h>
#include <time.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdlib.h>
typedef unsigned long long word;
extern void *bpf_object__open_file(const char *,const void *);
extern long libbpf_get_error(const void *);
extern int bpf_object__load(void *);
extern void *bpf_object__find_program_by_name(const void *,const char *);
extern void *bpf_program__attach(const void *);
extern int bpf_object__find_map_fd_by_name(const void *,const char *);
extern int bpf_map_lookup_elem(int,const void *,void *);
extern int bpf_link__destroy(void *);
extern void bpf_object__close(void *);
static word stamp(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    return (word)t.tv_sec*1000000000ULL+t.tv_nsec;
}
/* A callback after the last accepted map read cannot repair missing proof.
 * Closing a link must not change the accepted snapshot. */
static int complete(const word *r, word serial, word armed, word closing) {
    return serial && r[0]==serial && r[1]==1 && r[2]==1 && r[6]==1 &&
           r[10]==0 && r[11]==1 && r[19] && armed &&
           armed<r[16] && r[16]<=r[17] && r[17]<=closing &&
           armed<r[18] && r[18]<=closing;
}
int main(int argc,char **argv) {
    int owned=argc==2 && strcmp(argv[1],"--cell")==0;
    if (argc!=1 && !owned) return 5;
    word armed_ns=0,closing_ns=0;
    const char *names[]={"pid_end","mem_end","mem_offline","bind_fixture"};
    void *links[4]={0};
    void *obj=bpf_object__open_file("fixture.o",NULL);
    if (!obj || libbpf_get_error(obj)) return 1;
    int rc=2;
    if (bpf_object__load(obj)) goto done;
    int fd=bpf_object__find_map_fd_by_name(obj,"sample_map");
    if (fd<0) goto done;
    for(int i=0;i<4;i++){
        void *prog=bpf_object__find_program_by_name(obj,names[i]);
        if(!prog) goto done;
        void *link=bpf_program__attach(prog);
        if(!link || libbpf_get_error(link)) goto done;
        links[i]=link;
    }
    armed_ns=stamp();
    unsigned key=0;
    word row[25]={0}, snapshot[25]={0}, serial=0;
    int armed=0,partial=0;
    for(int i=0;i<180;i++){
        if (bpf_map_lookup_elem(fd,&key,row)) goto done;
        if (!armed && row[1]==1 && row[0]) {
            serial=row[0];
            printf("BOUND %llu\n",row[0]); fflush(stdout); armed=1;
        }
        if (owned && armed) {
            /* The supervisor releases this private pipe only after teardown.
             * EOF without the one-byte commit means the supervisor failed. */
            char msg;
            if (read(STDIN_FILENO,&msg,1)!=1 || msg!='D' ||
                read(STDIN_FILENO,&msg,1)!=0) { partial=1; break; }
            for (int j=0;j<100;j++) {
                if (bpf_map_lookup_elem(fd,&key,row)) goto done;
                if (row[10] || (row[2] && row[6] && row[11])) break;
                usleep(20000);
            }
            break;
        }
        if (row[10] || (row[2] && row[6])) break;
        /* Bound observers span private layer cleanup, still under timeout(50). */
        usleep(armed ? 220000 : 100000);
    }
    if (owned && !armed) goto done;
    memcpy(snapshot,row,sizeof(row));
    closing_ns=stamp();
    rc=partial ? 6 : 0;
done:
    for(int i=3;i>=0;i--) if(links[i] && bpf_link__destroy(links[i])) rc=3;
    word detached_ns=stamp();
    if(rc==0 || rc==6){
        printf("WINDOW %llu %llu %llu\n",armed_ns,closing_ns,detached_ns);
        if (bpf_map_lookup_elem(fd,&key,row)) rc=4;
        else {
            if (!partial && (!complete(snapshot,serial,armed_ns,closing_ns) ||
                detached_ns<closing_ns || memcmp(snapshot,row,sizeof(row)))) rc=7;
            printf("%s",rc==0 ? "FINAL" : "PARTIAL");
            for(int i=0;i<25;i++) printf(" %llu",row[i]);
            puts("");
        }
    }
    bpf_object__close(obj);
    return rc;
}
