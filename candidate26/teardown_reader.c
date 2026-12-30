/* Single fixed fixture object in a fresh private directory. Links expire on close. */
#include <stdio.h>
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
int main(void) {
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
    unsigned key=0;
    word row[18]={0};
    int armed=0;
    for(int i=0;i<180;i++){
        if (bpf_map_lookup_elem(fd,&key,row)) goto done;
        if (!armed && row[1]==1 && row[0]) {
            printf("BOUND %llu\n",row[0]); fflush(stdout); armed=1;
        }
        if (row[10] || (row[2] && row[6])) break;
        usleep(100000);
    }
    rc=0;
done:
    for(int i=3;i>=0;i--) if(links[i] && bpf_link__destroy(links[i])) rc=3;
    if(rc==0){
        if (bpf_map_lookup_elem(fd,&key,row)) rc=4;
        else {
            printf("FINAL");
            for(int i=0;i<18;i++) printf(" %llu",row[i]);
            puts("");
        }
    }
    bpf_object__close(obj);
    return rc;
}
