"""Read host BTF as data. Compare native and BPF target compiler layouts without loading."""
import hashlib,json,os,platform,subprocess,tempfile,struct
from pathlib import Path
from observe_fixture import inspect,layout,need

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def compare(native,bpf,offsets):
    need(len(native)==88 and native==bpf,'ABI disagreement')
    values=struct.unpack('<11Q',native)
    need(values[0]==offsets['mem_cgroup'] and values[4]==offsets['pids_cgroup'],'CSS disagreement')
    need(values[3]-values[2]==values[6]-values[5]==8 and all(x%8==0 and x<65536 for x in values),'counter layout')
    return dict(zip(('mem_css','peak','oom','oom_kill','pid_css','pid_slot0','pid_slot1','css_group',
                     'group_serial','group_kn','node_id'),values))

def run(out,root):
    src=Path(__file__).resolve().parent
    def cmd(*args,stream=subprocess.PIPE):
        out['step']=str(args[0])
        return subprocess.run(args,stdout=stream,cwd=root,timeout=20,check=True).stdout
    raw=Path('/sys/kernel/btf/vmlinux').read_bytes()
    out['btf']=inspect(raw,with_targets=True)
    offsets,enums=layout(raw)
    out['enums']=enums
    out['pid_semantics']='INCONCLUSIVE'
    oom,kill=enums['MEMCG_OOM'],enums['MEMCG_OOM_KILL']
    need(0<=oom<kill<32 and kill==oom+1,'unrecognized event positions')
    out['clang']=cmd('clang','--version').decode().splitlines()[0]
    cmd('gcc','-Wall','-Werror',src/'type_dump.c','-l:libbpf.so.1','-o','dump')
    with (root/'types.h').open('xb') as f:
        cmd('./dump',stream=f)
    out['header_sha256']=digest(root/'types.h')
    out['objects']={}
    for target in ['x86_64-linux-gnu','bpfel']:
        obj=target+'.o'
        cmd('clang','-target',target,'-O2','-Wno-unknown-attributes','-Wno-visibility',
            '-fno-addrsig','-I.',f'-DOOM={oom}',f'-DKILL={kill}','-c',src/'counter_types.c','-o',obj)
        dump=cmd('readelf','-x','.rodata',obj).decode('ascii')
        rows=[line.split() for line in dump.splitlines() if line.strip().startswith('0x')]
        need([int(r[0],16) for r in rows]==list(range(0,88,16)),'section extent')
        (root/(target+'.bin')).write_bytes(bytes.fromhex(''.join(v for i,row in enumerate(rows) for v in row[1:3 if i==5 else 5])))
        out['objects'][target]=digest(root/obj)
    out['matched_offsets']=compare(*[(root/(t+'.bin')).read_bytes() for t in out['objects']],offsets)
    out['step']='layout-comparison-only'

if __name__=='__main__':
    need(os.getuid()!=0 and os.environ['GITHUB_RUN_ATTEMPT']=='1' and platform.machine()=='x86_64','scope')
    out=dict(commit=os.environ['GITHUB_SHA'],run=os.environ['GITHUB_RUN_ID'],attempt=1,
             kernel=platform.release(),scope='compile-only',terminal='INCONCLUSIVE',production_eligible=False)
    try:
        with tempfile.TemporaryDirectory() as d:
            run(out,Path(d))
    finally:
        with open('abi.json','x') as f:json.dump(out,f,indent=2)
