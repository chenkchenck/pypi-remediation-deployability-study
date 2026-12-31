/* Read-only synthetic probe. No pinning, no ring buffer, no process data output. */
#include "types.h"
#define SEC(s) __attribute__((section(s),used))
typedef unsigned long long word;
struct counts {
    word serial, bound, pid_seen, maximum, local_max, local_failed, mem_seen, peak_pages, oom, killed, errors;
    word offline, off_peak, off_oom, off_killed, off_usage, offline_ns, free_ns;
    word pid_free_ns, leaf_id, low, high, max, group_kill, sock_throttled;
};
struct {
    int (*type)[2]; /* ARRAY */
    int (*max_entries)[1];
    unsigned int *key;
    struct counts *value;
} sample_map SEC(".maps");
static word (*clock_ns)(void)=(void *)5;
static void *(*lookup)(void *,const void *)=(void *)1;
static word (*host_identity)(void)=(void *)14;
static long (*read_field)(void *,unsigned int,const void *)=(void *)113;
static __attribute__((always_inline)) inline struct counts *sample(void) {
    unsigned int key=0;
    return lookup(&sample_map,&key);
}
/* The observer is activated only by the specified host reader on the selected
 * leaf. The container remains blocked in BOOT and need not call getpid. */
SEC("fentry/pids_current_read")
int bind_fixture(word *ctx) {
    if ((host_identity()>>32)!=HOST_READER) return 0;
    struct cgroup_subsys_state *css=(void *)ctx[0];
    if (css->cgroup->kn->id!=FIXTURE_ID) return 0;
    struct counts *s=sample();
    if (!s || s->bound) return 0;
    word serial=css->cgroup->self.serial_nr;
    if (!serial) { s->errors++; return 0; }
    s->leaf_id=css->cgroup->kn->id;
    s->serial=serial;
    s->bound=1;
    return 0;
}
#define GET(dst,src) do { if (read_field(&(dst),sizeof(dst),&(src))) { __sync_fetch_and_add(&s->errors,1); return 0; } } while(0)
#define SELECT() struct counts *s=sample(); if (!s || !s->bound) return 0; \
    struct cgroup_subsys_state *css=(void *)ctx[0]; \
    if (css->cgroup->self.serial_nr!=s->serial) return 0
SEC("fentry/pids_css_free")
int pid_end(word *ctx) {
    SELECT();
    struct pids_cgroup *p=(void *)((char *)css-__builtin_offsetof(struct pids_cgroup,css));
    s->pid_free_ns=clock_ns();
    GET(s->maximum,p->events[0].counter);
    GET(s->local_max,p->events_local[0].counter);
    GET(s->local_failed,p->events_local[1].counter);
    __sync_fetch_and_add(&s->pid_seen,1);
    return 0;
}
SEC("fentry/mem_cgroup_css_offline")
int mem_offline(word *ctx) {
    SELECT();
    struct mem_cgroup *m=(void *)((char *)css-__builtin_offsetof(struct mem_cgroup,css));
    GET(s->off_peak,m->memory.watermark);
    GET(s->off_usage,m->memory.usage.counter);
    GET(s->off_oom,m->memory_events[3].counter);
    GET(s->off_killed,m->memory_events[4].counter);
    s->offline_ns=clock_ns();
    __sync_fetch_and_add(&s->offline,1);
    return 0;
}
SEC("fentry/mem_cgroup_css_free")
int mem_end(word *ctx) {
    SELECT();
    struct mem_cgroup *m=(void *)((char *)css-__builtin_offsetof(struct mem_cgroup,css));
    s->free_ns=clock_ns();
    GET(s->low,m->memory_events[0].counter);
    GET(s->high,m->memory_events[1].counter);
    GET(s->max,m->memory_events[2].counter);
    GET(s->group_kill,m->memory_events[5].counter);
    GET(s->sock_throttled,m->memory_events[9].counter);
    GET(s->peak_pages,m->memory.watermark);
    GET(s->oom,m->memory_events[3].counter);
    GET(s->killed,m->memory_events[4].counter);
    __sync_fetch_and_add(&s->mem_seen,1);
    return 0;
}
char license_text[] SEC("license")="GPL";
