/* Compile-only projection. No hook, no helper calls, no loader.
 * Enum positions are separately checked against this host's BTF before compilation.
 */
#include "types.h"
#define CHECK(t,f) _Static_assert(sizeof(((struct t *)0)->f)==8,#t "." #f)
CHECK(mem_cgroup,memory.watermark);
CHECK(mem_cgroup,memory_events[0].counter);
CHECK(pids_cgroup,events[0].counter);
CHECK(cgroup,self.serial_nr);
CHECK(kernfs_node,id);
#define LENGTH(t,f) (sizeof(((struct t *)0)->f)/sizeof(((struct t *)0)->f[0]))
_Static_assert(LENGTH(mem_cgroup,memory_events)==10,"memory event inventory");
_Static_assert(LENGTH(pids_cgroup,events)==2,"unexpected PID array extent");
#define OFF(t,f) __builtin_offsetof(struct t,f)
const unsigned long long layout[] = {
    OFF(mem_cgroup,css),OFF(mem_cgroup,memory.watermark),
    OFF(mem_cgroup,memory_events[OOM].counter), OFF(mem_cgroup,memory_events[KILL].counter),
    OFF(pids_cgroup,css), OFF(pids_cgroup,events[0].counter), OFF(pids_cgroup,events[1].counter),
    OFF(cgroup_subsys_state,cgroup),OFF(cgroup,self.serial_nr),
    OFF(cgroup,kn),OFF(kernfs_node,id)
};
