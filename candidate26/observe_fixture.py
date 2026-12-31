"""Single-use synthetic cgroup teardown experiment. Never a production monitor."""
import struct
from retention_probe import need
from accounting_inventory import WIDTH,inspect

def layout(raw):
    _,_,_,base,off,size,so,ss=struct.unpack_from('<HBBIIIII',raw)
    names=raw[base+so:]
    def name(x):return names[x:names.index(0,x)].decode('ascii')
    offsets={}
    enums={}
    i=base+off
    while i<base+off+size:
        n,info,_=struct.unpack_from('<III',raw,i)
        k=(info>>24)&31
        count=info&65535
        i+=12
        if k==4 and name(n) in ('mem_cgroup','pids_cgroup'):
            for j in range(i,i+12*count,12):
                member,_,bits=struct.unpack_from('<III',raw,j)
                if name(member)=='css':
                    need(bits%8==0,'css alignment')
                    offsets[name(n)]=bits//8
        if k==6:
            for j in range(i,i+8*count,8):
                member,value=struct.unpack_from('<II',raw,j)
                if name(member) in ('MEMCG_LOW','MEMCG_HIGH','MEMCG_MAX','MEMCG_OOM','MEMCG_OOM_KILL','MEMCG_OOM_GROUP_KILL','MEMCG_SOCK_THROTTLED') or name(member).startswith(('PIDCG_', 'PIDS_', 'PID_CGROUP_')):
                    enums[name(member)]=value
        i+=WIDTH[k]*(count if k in (4,5,6,13,15,19) else 1)
    return offsets,enums

def program(inode,offsets,enums):
    need(type(inode) is int and inode>0,'inode')
    m,p=offsets['mem_cgroup'],offsets['pids_cgroup']
    oom,kill=enums['MEMCG_OOM'],enums['MEMCG_OOM_KILL']
    need(0<=m<65536 and 0<=p<65536 and 0<=oom<kill<32,'layout')
    # Historical fixture is disabled. Its single-slot interpretation is unverified.
    return f"""
tracepoint:syscalls:sys_enter_getpid
/cgroup == {inode} && !@selected/
{{
  @serial = ((struct task_struct *)curtask)->cgroups->dfl_cgrp->self.serial_nr;
  @selected = 1;
  printf("BOUND %llu\\n", @serial);
}}
kprobe:mem_cgroup_css_free
/@selected && @serial && ((struct cgroup_subsys_state *)arg0)->cgroup->self.serial_nr == @serial/
{{
  $m = (struct mem_cgroup *)(arg0 - {m});
  printf("MEM %llu %llu %llu %llu\\n", @serial, $m->memory.watermark,
         $m->memory_events[{oom}].counter, $m->memory_events[{kill}].counter);
  @mem = @mem + 1;
}}
kprobe:pids_css_free
/@selected && @serial && ((struct cgroup_subsys_state *)arg0)->cgroup->self.serial_nr == @serial/
{{
  $p = (struct pids_cgroup *)(arg0 - {p});
  printf("PID %llu %llu\\n", @serial, $p->events[0].counter);
  @pid = @pid + 1;
}}
interval:s:1 /@mem && @pid/ {{ exit(); }}
END {{ printf("END %llu %llu\\n", @mem, @pid); clear(@serial); clear(@selected); clear(@mem); clear(@pid); }}
"""

def main(out):
    raise RuntimeError('retired single-slot observer: ambiguous PID events')

if __name__=='__main__':
    main({})
