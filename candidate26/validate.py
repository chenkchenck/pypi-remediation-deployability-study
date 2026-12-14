"""Read-only verifier for the synthetic run. Expected digest comes from Actions."""
import hashlib, json, stat, sys, zipfile
from pathlib import Path, PurePosixPath
from review import require

def verify_member(name,mode):
    require(name and '/' not in name and '..' not in name and '\\' not in name
            and PurePosixPath(name).suffix=='.json' and not stat.S_ISLNK(mode),'unsafe path')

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

def verify(path,expected):
    require(hashlib.sha256(path.read_bytes()).hexdigest()==expected,'archive digest')
    seen=set()
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            verify_member(info.filename,info.external_attr>>16)
            r=json.loads(z.read(info))
            require(r['execution_id'] not in seen and info.filename==r['execution_id']+'.json','duplicate')
            seen.add(r['execution_id'])
            require(r['key']==['synthetic-'+r['execution_id'],r['key'][1],'linux/amd64'],'cross-cell')
            require(r['fingerprint']==hashlib.sha256(Path(__file__).with_name('config.json').read_bytes()).hexdigest(),'fingerprint')
            verify_state(r)
            yield r
if __name__=='__main__':
    from collections import Counter
    counts=Counter((r['key'][1],r['stage']) for r in verify(Path(sys.argv[1]),sys.argv[2]))
    require(counts==Counter((v,m) for v in ('3.11','3.12','3.13') for m in
            ['normal','normal','bytes','inodes','pids','timeout','exit137','oom']),'matrix')
    print('PASS',counts)
