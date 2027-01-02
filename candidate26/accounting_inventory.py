"""Offline type-name inventory for resource accounting. No kernel programs or attachment."""
import hashlib,json,os,platform,struct
from pathlib import Path

FIELDS={
    'mem_cgroup':{'css','memory','memory_events','memory_events_local'},
    'page_counter':{'usage','watermark','local_watermark'},
    'pids_cgroup':{'css','counter','events','events_limit','events_local'},
    'cgroup_subsys_state':{'cgroup','id','serial_nr'},
    'cgroup':{'kn','self','subsys'},
    'kernfs_node':{'id'},
}
FUNCTIONS={'pids_current_read','mem_cgroup_css_offline','mem_cgroup_css_free','pids_css_offline',
           'pids_css_free','css_free_rwork_fn','css_killed_work_fn','cgroup_rmdir'}
# BTF v1 variable payload widths (bytes). No locations, offsets or addresses exported.
WIDTH={0:0,1:4,2:0,3:12,4:12,5:12,6:8,7:0,8:0,9:0,10:0,11:0,
       12:0,13:8,14:4,15:12,16:0,17:4,18:0,19:12}
def require(b):
    if not b:raise ValueError('invalid type inventory')

OBSERVER_CALLBACKS=('pids_css_free','mem_cgroup_css_free','mem_cgroup_css_offline','pids_current_read')

def inspect(raw,*,with_targets=False):
    magic,version,flags,base,off,size,so,ss=struct.unpack_from('<HBBIIIII',raw)
    require((magic,version,flags)==(0xeb9f,1,0) and 24<=base and off+size<=so
            and base+so+ss==len(raw) and ss>0)
    strings=raw[base+so:]
    require(strings[0]==strings[-1]==0)
    def name(pos):
        require(pos<ss)
        return strings[pos:strings.index(0,pos)].decode('ascii')
    types={}
    callbacks=set()
    targets={}
    type_id=0
    i=base+off
    while i<base+off+size:
        type_id+=1
        n,info,_=struct.unpack_from('<III',raw,i)
        k=(info>>24)&31
        length=info&65535
        require(k in WIDTH)
        i+=12
        end=i+WIDTH[k]*(length if k in (4,5,6,13,15,19) else 1)
        require(end<=base+off+size)
        if k==4 and name(n) in FIELDS:
            key=name(n)
            names={name(struct.unpack_from('<I',raw,j)[0]) for j in range(i,end,12)}
            types.setdefault(key,[]).append(sorted(names&FIELDS[key]))
        if k==12 and name(n) in FUNCTIONS:callbacks.add(name(n))
        i=end
        if with_targets and k==12 and name(n) in OBSERVER_CALLBACKS:
            require(name(n) not in targets)
            targets[name(n)]=type_id
    result=dict(structures=types,callbacks=sorted(callbacks),sha256=hashlib.sha256(raw).hexdigest())
    if with_targets:
        require(set(targets)==set(OBSERVER_CALLBACKS))
        result['observer_targets']=targets
    return result

if __name__=='__main__':
    require(os.getuid()!=0 and os.environ['GITHUB_RUN_ATTEMPT']=='1')
    raw=Path('/sys/kernel/btf/vmlinux').read_bytes()
    info=inspect(raw)
    info.update(commit=os.environ['GITHUB_SHA'],run=os.environ['GITHUB_RUN_ID'],
                attempt=1,kernel=platform.release(),machine=platform.machine(),
                scope='read-only-metadata',terminal='INCONCLUSIVE',production_eligible=False)
    with open('accounting.json','x') as f:json.dump(info,f,indent=2)
