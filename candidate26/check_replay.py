"""External verification of the three synthetic nine-stage cells."""
import hashlib,json,sys,zipfile
from pathlib import Path
from rehearsal import stages,IMAGES
from runtime26 import policy,fingerprint
from review import require
from validate import verify_member

def check_cell(c,v,commit,run,attempt):
    require(c['synthetic'] is True and c['cleanup'] is True,'scope or cleanup')
    require((c['commit'],c['run_id'],c['attempt'])==(commit,run,attempt),'run binding')
    require(c['key']==['synthetic-fixture',v,'linux/amd64'] and c['image']==IMAGES[v],'cell binding')
    a=c['admission']
    require(a['config']==policy and c['fingerprint']==fingerprint,'resource identity')
    require(a['host'][0]>=policy['host_reserve'] and a['filesystem'].startswith('ext4') and
            'noexec' not in a['filesystem'] and 'nodev' in a['filesystem'] and 'nosuid' in a['filesystem'],'mount')
    require(policy['min_free_bytes']<=a['available'][0]<=a['filesystem_capacity']<=policy['nominal_bytes'] and
            policy['min_free_inodes']<=a['available'][1]<=a['inodes']==policy['nominal_inodes'],'admission')
    require([r['stage'] for r in c['records']]==stages,'stage plan')
    require(len({r['container'] for r in c['records']})==len(stages),'container reuse')
    for r in c['records']:
        require(r['execution_id']==f"fixture-{v}-{r['stage']}",'execution')
        s=r['state']
        require(s['ExitCode']==0 and s['Pid']==0 and s['Running'] is False and not s['Error'] and
                s['OOMKilled'] is False and not r.get('timeout') and r['removed'] is True,'termination')
        require(len(r['container'])==64 and r['container'] in r['cgroup'] and r['samples'],'samples')
        for x in r['samples']:
            m=x['metrics']
            require(m['memory.max']==str(policy['memory']) and m['pids.max']==str(policy['pids'])
                    and int(m['memory.peak'])>0 and int(m['pids.current'])<=policy['pids'],'limits')
            q,p=map(int,m['cpu.max'].split())
            require(q==p*policy['cpus'] and p>0 and x['host'][0]>=policy['host_reserve'],'reserve')
            for k,fields in [('pids.events',['max']),('memory.events',['oom','oom_kill'])]:
                events=dict(line.split() for line in m[k].splitlines())
                require(all(events[f]=='0' for f in fields),'resource event')
        if r['stage']=='dependency_resolution':
            require(r['report']['install'][0]['metadata']['name']=='fixture','report')
        if r['stage']=='import_smoke_test':require('IMPORT_SMOKE_MODULES=fixture' in r['stdout'],'import')

def check_archive(path,digest,commit,run,attempt):
    require(hashlib.sha256(path.read_bytes()).hexdigest()==digest,'archive digest')
    with zipfile.ZipFile(path) as z:
        require(sorted(z.namelist())==sorted(v+'.json' for v in IMAGES),'shards')
        for info in z.infolist():
            verify_member(info.filename,info.external_attr>>16)
            check_cell(json.loads(z.read(info)),info.filename[:-5],commit,run,attempt)
    print('synthetic Layer C: 3 images x 9 stages verified')
if __name__=='__main__':check_archive(Path(sys.argv[1]),*sys.argv[2:])
