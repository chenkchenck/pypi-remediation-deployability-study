"""Offline: only reads trusted fixed records. Never executes archive members."""
import json,hashlib,zipfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
def sha(b):return hashlib.sha256(b).hexdigest()
def argv(*args):return sha(('\0'.join(args)+'\0').encode())
import glob
run_data,=[json.loads(p.read_bytes()) for p in Path('raw').glob('*.run.json') if json.loads(p.read_bytes())['path'].endswith('/predelete26.yml')]
commit,run=run_data['head_sha'],run_data['id']
assert run_data['run_attempt']==1 and run_data['head_branch']=='stage2-terminal-evidence-rc6'
import os
version=os.environ['VERSION']
pins={'3.11': '8c5ffc78ba3d3f9c67cdf698a6f98881c6d6a7b00ee034ac9599e11498cdea57', '3.12': '58c7b4bf0a2971f50367767c8bcaf61fd48f473e4b568d6a9873af11cefe9d7d', '3.13': 'ebbec31dc3c73a5d53c33dd0a6c2e868e9a112fd991617bedff8ac5bb4d367d3'}
raw=Path('raw')
items=json.loads((raw/f'{run}.artifacts.json').read_bytes())['artifacts']
assert len(items)==3 and {i['name'] for i in items}=={'synthetic-predelete-'+v for v in pins}
artifact,=[i for i in items if i['name']=='synthetic-predelete-'+version]
f=raw/(str(artifact['id'])+'.zip')
assert artifact['workflow_run']['head_sha']==commit
assert artifact['workflow_run']['id']==run and artifact['digest']=='sha256:'+sha(f.read_bytes())
z=zipfile.ZipFile(f)
assert z.testzip() is None and len(z.namelist())==len(set(z.namelist()))
assert z.read('identity').decode().split()==[commit,str(run),'1','trial']
def get(n):return json.loads(z.read(n))
supervisor=get('supervisor')
outer=get('peer')
assert 'end' in outer and 'watch_failure' not in outer and outer['before']==outer['after']
manager=outer['before']['identity']
assert manager['sha']==supervisor['pins']['/usr/bin/containerd'] and manager['argv_sha']==argv(*supervisor['args'])
assert get('manager-shutdown')==dict(status=0,clean=True) and z.read('cleanup')==b'cleaned\n'
assert get('shutdown.json')==dict(status=0,scope_exists=False) and get('losses')==[]
base=Path(supervisor['args'][-1]).parent
shim='/usr/bin/containerd-shim-runc-v2'
ids=set()
summary={}
stages=['metadata_verification', 'artifact_acquisition', 'artifact_integrity_verification', 'compatibility_inspection', 'dependency_resolution', 'dependency_acquisition', 'build_and_installation', 'import_smoke_test', 'evidence_archival']
online=['dependency_resolution', 'dependency_acquisition']
labels=['load']+[name+':'+phase for name in stages for phase in ['create','release','removed']]+['close']
assert [k for k,v in outer['checks']]==labels
times=dict(outer['checks'])
assert list(times.values())==sorted(set(times.values())) and times['close']==outer['end']
previous=outer['begin']
assert previous<times['load']
if run_data['conclusion']=='success':
    assert get('windows')==dict(windows=9,terminal='INCONCLUSIVE',production_eligible=False)
else:
    assert 'windows' not in z.namelist()

for case in stages:
    row=get(case+'.json')
    cid=row['id']
    assert cid not in ids and row['stage']==case and row['removed'] is True and row['production'] is False
    ids.add(cid)
    peer=row['peer']
    assert sha(z.read(cid+'.start'))==row['start_sha']
    assert [n for n,t in peer['checks']]==['release','close'] and peer['checks'][-1][1]==peer['end']
    assert previous<times[case+':create']<peer['begin']
    assert row['start']['end']<times[case+':release']<peer['checks'][0][1]<row['released']
    assert row['checked']<peer['end']<times[case+':removed']
    a,b=[sorted(row[s]['mounts'],key=lambda m:m['Destination']) for s in ('created','running')]
    destinations={'/tmp','/mnt/site','/mnt/cache','/mnt/stage2_report'}
    if case not in online:destinations.add('/mnt/offline_cache')
    assert a==b and len(a)==len(destinations) and {m['Destination'] for m in a}==destinations
    assert row['created']['env_sha256']==row['running']['env_sha256']
    assert row['limits']=={'cpu.max':'200000 100000','pids.max':'128','memory.max':'4294967296','memory.swap.max':'0'}
    assert row['user']=='65534:65534' and (row['host']['NetworkMode']==get('volume')['bridge']['name'] and row['host']['Dns']==['127.0.0.1'] if case in online else row['host']['NetworkMode']=='none' and not row['host']['Dns']) and row['host']['Privileged'] is False and row['host']['ReadonlyRootfs'] is True
    assert peer['before']==peer['after']==outer['before']
    assert previous<peer['begin']<row['start']['begin']<row['start']['end']<row['released']
    bundle=f'{base}/s/io.containerd.runtime.v2.task/{base.name}/{cid}'
    prefix=['--root',f'{base}/runtime/exec/runtime-runc/{base.name}','--log',bundle+'/log.json','--log-format','json']
    assert get(cid+'.start')['args']==prefix+['start',cid]
    previous=row['released']
    for i in (1,2):
        assert row['journal']['callback_sha256'][str(i)]==[sha(z.read(f'{cid}/{i}/'+n)) for n in ('entry','result')]
        a,b=[get(f'{cid}/{i}/'+s) for s in ('entry','result')]
        assert previous<a['entered']<b['begin']<b['end']<=b['checked']<row['checked']<peer['end']
        previous=b['checked']
        assert a['id']==cid and a['slot']==i and b['rc']==0 and a['runtime']==supervisor['pins']['/usr/bin/runc']
        caller=a['caller']
        assert caller['cid']==cid and caller['sha']==supervisor['pins'][shim] and caller['exe']==shim
        if i==1:
            assert caller==row['parent'] and a['args']==prefix+['delete',cid]
            snap=a['snapshot']
            group=a['before'][0]
            assert a['before']==[group,row['start']['group']]==[group,snap['group']]
            assert a['entered']<snap['begin']<snap['end']<b['begin']
        else:
            origin=a['origin']
            assert a['entered']<=origin['begin']<origin['end']<b['begin']
            assert origin['caller']==caller and origin['manager']==manager and origin['manager_pid']==peer['before']['credentials'][0]
            assert caller['argv_sha']==argv(shim,'-namespace',base.name,'-address',str(base/'containerd.sock'),'-publish-binary','/usr/bin/containerd','-id',cid,'-bundle',bundle,'delete')
            assert a['before']==[group,None] and a['args']==prefix+['delete','--force',cid]
        assert b['after']==[group,None]
    previous=peer['end']
    for key in ('memory.events','pids.events'):
        delta={k:n-row['baseline'][key][k] for k,n in row['end'][key].items()}
        assert delta==row['event_span'][key]
        for trace,expected in [(row['start'],dict.fromkeys(delta,0)),(snap,delta)]:
            samples=[dict((k,int(v)) for k,v in map(str.split,line.splitlines())) for name,_,line,_ in trace['entries'] if name==key]
            assert samples and all(x==expected for x in samples)
    m=row['event_span']['memory.events']
    p=row['event_span']['pids.events']['max']
    assert (p>0)==(case=='pids') and (m['oom_kill']>0)==row['state']['OOMKilled']==(case=='oom')
    assert row['state']['ExitCode']==row['attached']==0
    summary[case]=[cid,row['attached'],m['oom_kill'],p]
assert len(ids)==9
print(json.dumps(dict(records=summary,run=run,commit=commit,job=run_data['conclusion'],outer_watch='closed',terminal='INCONCLUSIVE',production='HOLD'),indent=2))
