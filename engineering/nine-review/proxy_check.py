import sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from volume_check import *
proof=v['bridge']
assert proof['removed'] and v['proxy_removed'] and proof['proxy_id']==v['proxy_id']
assert proof['origin_sha256']==sha(zipfile.ZipFile('source.zip').read('candidate26/joined_origin.py'))
for trace in [get('initial-network'),proof['before'],proof['after']]:
    assert trace['net']==trace['daemon']==proof['before']['net']!=trace['host']
    assert trace['links']==['lo'] and trace['routes']==trace['routes6']==[]
for k in ['network_admitted','network_retiring']:
    net=proof[k]['inspection']
    assert net['Internal'] is True and net['Id']==proof['network_id'] and not net['Containers']
    assert net['Labels']['stage2']==proof['cell']
hashes={k:sha(base64.b64decode(b,validate=True)) for k,b in plan['files'].items()}
assert v['downloads']==hashes
seen=set()
windows=[]
for stage,action,quality in [('dependency_resolution','fetched_and_cached','fresh_verified'),('dependency_acquisition','cache_hit','hit_verified')]:
    row=get(stage+'.json')
    assert row['run_id']==str(run) and row['python_version']==version
    assert row['host']['NetworkMode']==proof['name']
    routes=[s.split() for s in row['routes'].splitlines()[1:]]
    assert len(routes)==1 and routes[0][1:3]==['00001EAC','00000000'] and routes[0][7]=='00FFFFFF'
    for key in ('proxy_before','proxy_during','proxy_after'):
        snapshot=row[key]
        assert snapshot['network_id']==proof['network_id'] and snapshot['internal'] and not snapshot['ipv6']
        assert set(snapshot['members'])==({v['proxy_id'],row['id']} if key=='proxy_during' else {v['proxy_id']})
        assert snapshot['proxy']==proof['proxy_attachment']['peer']
    raw=base64.b64decode(row['event_log_b64'],validate=True)
    events=[json.loads(l) for l in raw.splitlines()]
    assert len(events)==4 and events==row['events']
    logs=[json.loads(l) for l in base64.b64decode(row['window_b64'],validate=True).splitlines()]
    assert logs[:len(windows)]==windows and len(logs)==len(windows)+8
    for event in events:
        assert all(event[k]==row[k] for k in ('run_id','python_version','execution_id','stage','target_id'))
        assert event['action']==action and event['integrity']==quality and event['event_id'] not in seen
        seen.add(event['event_id'])
        if event['filename'].endswith('.whl'):assert event['sha256']==hashes[event['filename']]
        start,end=[l for l in logs if l['connection']==event['connection']]
        assert start['phase']=='open' and end['phase']=='close' and end['event_id']==event['event_id']
        assert start['client']==end['client']==row['proxy_during']['target']['address']
    windows=logs
r=get('dependency_resolution.json')
report=base64.b64decode(r['report_b64'],validate=True)
assert sha(report)==v['report_sha']==r['report_sha256']
assert {i['metadata']['name']:i['download_info']['archive_info']['hashes']['sha256'] for i in json.loads(report)['install']}=={k.split('-')[0]:h for k,h in hashes.items()}
print('synthetic TLS only: 8 requests, 16 window entries, 3 wheels, no formal release')
