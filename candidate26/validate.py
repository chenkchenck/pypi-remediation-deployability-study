"""Read-only verifier for the synthetic run. Expected digest comes from Actions."""
import hashlib, json, stat, sys, zipfile
from pathlib import Path, PurePosixPath
from review import require

def verify_member(name,mode):
    require(name and '/' not in name and '..' not in name and '\\' not in name
            and PurePosixPath(name).suffix=='.json' and stat.S_IFMT(mode) in (0,stat.S_IFREG),'unsafe path')

def verify_state(r):
    require(r.get('cleanup') is True and r['recovered']==r['host_before'],'cleanup')
    s=r['state']
    require(not s['Running'] and s['Pid']==0,'residual process')
    require(s['OOMKilled']==(r['stage']=='oom'),'OOM mismatch')
    require(bool(r.get('timeout'))==(r['stage']=='timeout'),'timeout mismatch')
    require(s['ExitCode']==(137 if r['stage'] in ('oom','timeout','exit137') else 0),'exit code')
    samples=[json.loads(x) for x in r['stdout'].splitlines()]
    first=samples[0]
    require([first['free'],first['ifree']]==r['host_before'],'forged metrics')
    require(first['inodes']==1024 and 0<first['bytes']<=33554432,'geometry')
    require(' - ext4 ' in first['mount'] and 'nodev' in first['mount'] and 'nosuid' in first['mount'],'mount')
    if r['stage'] in ['bytes','inodes']:
        full=samples[1]
        require(full['event']=='ENOSPC','missing exhaustion')
        require(full['ifree']==0 if r['stage']=='inodes' else full['free']<1048576 and full['ifree']>0,'quota')
    require(first['cgroup']['pids.max']=='32' and first['cgroup']['memory.max']=='134217728','limits')

def identity(r,commit,run,attempt,kind):
    base=Path(__file__).resolve().parent
    images=json.loads((base.parent/'audit25/images.json').read_bytes())
    v=r['key'][1]
    require((r.get('commit'),r.get('run_id'),r.get('attempt'))==(commit,run,attempt),'run binding')
    require(v in images and r['image']==images[v],'image binding')
    mode=r['stage']
    ids=([f'compile-{v}-{i}' for i in range(4)] if kind=='build' else
         [hashlib.sha256(f"{v}:{mode}:{i}".encode()).hexdigest()[:32] for i in range(2 if mode=='normal' else 1)])
    require(r['execution_id'] in ids and (mode=='compile')==(kind=='build'),'execution binding')
    require(r.get('removed') is True and r.get('cleanup') is True,'cleanup evidence')
    require(r['container'] in r['cgroup'] and len(r['container'])==64,'cgroup identity')
    require(r['samples'],'missing host evidence')
    pressure=0
    for x in r['samples']:
        m=x['metrics']
        for k in ('pids.events','memory.events','cpu.stat'):
            events=dict(line.split() for line in m[k].splitlines())
            if k=='pids.events':pressure=max(pressure,int(events['max']))
            elif k=='memory.events':require(int(events['oom_kill'])>=0,'memory event')
            else:require(int(events['usage_usec'])>=0,'CPU evidence')
        require(int(m['memory.peak'])>0 and int(m['pids.current'])>=0,'peak evidence')
        quota,period=map(int,m['cpu.max'].split())
        require(quota==(2 if kind=='build' else 1)*period,'CPU limit')
        require(m['pids.max']==('128' if kind=='build' else '32') and
                m['memory.max']==('4294967296' if kind=='build' else '134217728'),'kernel limits')
    require((pressure>0)==(mode=='pids'),'PID event mismatch')

def verify(path,expected,commit=None,run=None,attempt=None,kind='stress'):
    from runtime26 import policy,fingerprint
    require(hashlib.sha256(path.read_bytes()).hexdigest()==expected,'archive digest')
    seen=set()
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            verify_member(info.filename,info.external_attr>>16)
            r=json.loads(z.read(info))
            require(r['execution_id'] not in seen and info.filename==r['execution_id']+'.json','duplicate')
            seen.add(r['execution_id'])
            require(r['key']==['synthetic-'+r['execution_id'],r['key'][1],'linux/amd64'],'cross-cell')
            require(commit and run and attempt,'missing independent identity')
            identity(r,commit,run,attempt,kind)
            if kind=="build":
                a=r['admission']
                require(r['fingerprint']==fingerprint and a['config']==policy and r['synthetic'] is True,'config')
                require(policy['min_free_bytes']<=a['available'][0]<=a['filesystem_capacity']<=policy['nominal_bytes']
                        and policy['min_free_inodes']<=a['available'][1]<=a['inodes']==policy['nominal_inodes'],'capacity')
                require(a['host'][0]>=policy['host_reserve'] and 'noexec' not in a['filesystem'],'host')
                require(r['state']['ExitCode']==0 and not r['state']['OOMKilled'] and not r.get('timeout')
                        and json.loads(r['stdout'].splitlines()[-1])['pep517'] is True,'build')
                yield r
                continue
            require(r['fingerprint']==hashlib.sha256(Path(__file__).with_name('config.json').read_bytes()).hexdigest(),'fingerprint')
            verify_state(r)
            yield r
if __name__=='__main__':
    from collections import Counter
    counts=Counter((r['key'][1],r['stage']) for r in verify(Path(sys.argv[1]),*sys.argv[2:]))
    require(counts==Counter((v,m) for v in ('3.11','3.12','3.13') for m in (['compile']*4 if sys.argv[-1]=='build' else
            ['normal','normal','bytes','inodes','pids','timeout','exit137','oom'])),'matrix')
    print('PASS',counts)
