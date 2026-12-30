/* Offline BTF C declarations via the public libbpf ABI. No BPF load or attach. */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
struct btf;
struct btf_dump;
extern struct btf *btf__parse_raw(const char *, const void *);
extern int btf__find_by_name_kind(const struct btf *, const char *, uint32_t);
extern struct btf_dump *btf_dump__new(const struct btf *, void (*)(void *,const char *,va_list), void *, const void *);
extern int btf_dump__dump_type(struct btf_dump *, uint32_t);
extern void btf_dump__free(struct btf_dump *);
extern void btf__free(struct btf *);
extern long libbpf_get_error(const void *);
static void output(void *unused,const char *fmt,va_list args) {
    (void)unused;
    if (vprintf(fmt,args)<0) exit(5);
}
int main(void) {
    const char *types[]={"mem_cgroup","pids_cgroup","cgroup","kernfs_node","task_struct","css_set"};
    struct btf *b=btf__parse_raw("/sys/kernel/btf/vmlinux",NULL);
    if (!b || libbpf_get_error(b)) return 1;
    struct btf_dump *d=btf_dump__new(b,output,NULL,NULL);
    if (!d || libbpf_get_error(d)) return 2;
    for (unsigned i=0;i<sizeof(types)/sizeof(*types);i++) {
        int id=btf__find_by_name_kind(b,types[i],4);
        if (id<=0 || btf_dump__dump_type(d,id)) return 3;
    }
    btf_dump__free(d);
    btf__free(b);
    return fflush(stdout)==0 ? 0:4;
}
