import sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from audit import *
v=get('volume')
g=v['volume_guard']
b=g['binding']
ad=v['admission']
assert v['cleanup'] is v['detached'] is True and g['status']=='released'
assert b['run']==str(run) and b['commit']==commit and b['attempt']=='1' and b['job']=='trial'
assert b['cell']==v['key']==['synthetic-private',z.read('image').decode().split()[0],'linux/amd64']
names=set()
for phase in ['start','end']:
    n='stage2-volumes/'+b['id']+'.'+phase+'.json'
    names.add(n)
    assert sha(z.read(n))==g[phase+'_sha256'] and get(n)['binding']==b
assert names=={p for p in z.namelist() if p.startswith('stage2-volumes/')}
end=get(n)
assert end['decision']=='clean' and end['start_sha256']==g['start_sha256'] and end['loop']==v['loop']
assert ad['mount']==end['path']+'/fs' and end['recovered']==v['host_recovered']
config=zipfile.ZipFile('source.zip').read('candidate26/resources.json')
assert sha(config)==v['fingerprint'] and json.loads(config)==ad['config']
fs,flags=ad['filesystem'].split()
assert fs=='ext4' and {'rw','nodev','nosuid'}<=set(flags.split(',')) and 'noexec' not in flags
assert 8*2**30<=ad['available'][0]<=ad['filesystem_capacity']<=10*2**30
assert 262144<=ad['available'][1]<=ad['inodes']==327680
def point(p):
    assert p['host'][0]>=4*2**30 and p['paths']==v['directories']
    assert 8*2**30<=p['free'][0]<=ad['filesystem_capacity'] and 262144<=p['free'][1]<=327680
    return p['at']
import ast
def literal(file,key):
    tree=ast.parse(zipfile.ZipFile('source.zip').read('candidate26/'+file))
    node,=[x for x in tree.body if isinstance(x,ast.Assign) and getattr(x.targets[0],'id',None)==key]
    return ast.literal_eval(node.value)
boot=literal('admission26.py','BOOT')
plan=json.loads(Path('plan-'+version+'.json').read_bytes())
assert plan==get('plan')
images=zipfile.ZipFile('source.zip').read('audit25/images.json')
assert sha(images)=='989d8b05d82fb81b7234fa4362fa2b6221004475593979a1905934126c3463be'
assert plan['image']==json.loads(images)[version] and plan['image'] in z.read('image').decode().split('[')[1].split(']')[0].split()
assert z.read('image').decode().strip().endswith('linux/amd64')
programs=json.loads(Path('closed-'+version+'.json').read_bytes())['commands']
assert programs==get('online-commands')
programs.update(plan['commands'])

prefix=['/usr/local/bin/python','-I','-S','-B','-c']
last=point(v['before'])
assert len(v['records'])==9
for case,rec in zip(stages,v['records']):
    row=get(case+'.json')
    assert row['command']==prefix+[boot]+programs[case]
    assert rec==dict(stage=case,execution_id=row['execution_id'],container=row['id'],removed=True)
    assert last<point(row['disk_before'])<point(row['disk_release'])<point(row['disk_after'])
    last=point(row['disk_after'])
    ns=row['namespace']
    assert row['host']['Tmpfs']=={'/dev/mqueue':'ro,nosuid,nodev,noexec,size=4096'}
    assert row['created']['env_keys']==row['running']['env_keys']
    assert set(row['running']['env_keys'])==set(get('anchor-created')['env_keys'])|{'HOME','TMPDIR','PIP_DISABLE_PIP_VERSION_CHECK'}|({'HTTP_PROXY','HTTPS_PROXY','NO_PROXY','PIP_TRUSTED_HOST','PIP_INDEX_URL'} if case in online else {'PIP_NO_INDEX','PIP_FIND_LINKS'})
    mq,=[l.split() for l in ns['lines'] if l.split()[4]=='/dev/mqueue']
    assert {'ro','nodev','nosuid','noexec'}<=set(mq[5].split(',')) and ns['writable']['/dev/mqueue'] is False
    assert ns['uid']==ns['gid']==65534 and int(ns['cap'],16)==0 and ns['mount_ns']==ns['init_ns']
    assert ns['no_new_privs']=='1' and ns['seccomp']=='2'
    for k,d in [('cache','/mnt/cache'),('tmp','/tmp'),('report','/mnt/stage2_report'),('site','/mnt/site')]+([] if case in online else [('offline_cache','/mnt/offline_cache')]):
        writable=k not in ('cache','offline_cache') and not (case=='import_smoke_test' and k=='site')
        m,=[x for x in row['running']['mounts'] if x['Destination']==d]
        assert m['Source']==ad['mount']+'/'+k and m['RW'] is writable and m['Propagation']=='rprivate' and m['Type']=='bind'
        line,=[l.split() for l in ns['lines'] if l.split()[4]==d]
        assert line[2:4]==[v['loop'],'/'+k] and ns['writable'][d] is writable and ('rw' if writable else 'ro') in line[5].split(',') and 'noexec' not in line[5]
assert last<point(v['after'])
print('synthetic disk only',ad['available'],v['loop'],g['status'])
import base64
inputs={('cache/' if k.startswith('consumer-') else 'offline_cache/')+k:sha(base64.b64decode(b,validate=True)) for k,b in plan['files'].items() if k.startswith('consumer-')}
before=inputs
inputs={('cache/' if k.startswith('consumer-') else 'offline_cache/')+k:sha(base64.b64decode(b,validate=True)) for k,b in plan['files'].items()}
assert v['inputs']==inputs
assert v['handoff']['pins']=={k.split('/')[1]:h for k,h in inputs.items() if k.startswith('offline_cache/')}
assert get('dependency_acquisition.json')['disk_after']['at']<v['handoff']['at']<get('build_and_installation.json')['disk_before']['at']
for i,k in enumerate(stages):
    r=get(k+'.json')
    assert all(r[p]['inputs']==(before if i<6 else inputs) for p in ['disk_before','disk_release','disk_after'])
    assert r['state']['OOMKilled'] is False and r['attached']==0
assert get('import_smoke_test.json')['stdout'].strip()=='IMPORT_SMOKE_MODULES=consumer'
assert get('evidence_archival.json')['stdout'].strip()=='evidence_archival_ready'
assert 'VERIFIED_ARTIFACT_SHA256='+inputs['cache/consumer-1-py3-none-any.whl'] in get('artifact_integrity_verification.json')['stdout']
tree=v['installed']['tree']['files']
assert {k:sha(base64.b64decode(b,validate=True)) for k,b in tree.items()}==v['installed']['hashes']
import io
for k,b in plan['files'].items():
    name=k.split('-')[0]
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(b,validate=True))) as wheel:
        for f in [name+'.py',name+'-1.dist-info/METADATA',name+'-1.dist-info/WHEEL']:
            assert wheel.read(f)==base64.b64decode(tree[f],validate=True)
print('9 commands, 27 input checks, 3 installed payloads verified')
