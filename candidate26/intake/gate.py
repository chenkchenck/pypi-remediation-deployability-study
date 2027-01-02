"""Synthetic cross-job replay. Never a grant or independent controller."""
import sys,json,base64,hashlib,re,collections,os
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from terminal_audit import review as terminal
from ledger import need,wire
from verify import sha
from evidence import decode
from rebuild import bind,rebuild
images={'3.11':'9d7e0f964ba1348eed5805424131844dd261277ec623f70cf9adbebcf3e08cac','3.12':'d497f3e5689c500c07dd6c13dee73cd21ed4da604e09ecd99059843c09ab8cd6','3.13':'1027b00b5e347f838a953a6788820eaa24d51a61a13570020011bb85b86ae598'}
def review(files,v,commit,run):
    need("late_review.json" in files,"official late review missing")
    load=lambda k:decode(files[k])
    image='sha256:'+images[v]
    need(load('image')==dict(id=image,ref=decode((ROOT/'fixed/images').read_bytes())[v],platform='linux/amd64'),'image')
    records=terminal(files,v,commit,run,image,decode((ROOT/'fixed/resources').read_bytes()),cold=True)
    volume=load('volume')
    cap=volume['cold_admission']
    need(cap['available'][0]>=2**33 and cap['available'][1]>=262144 and
         cap['host'][0]>=2**32 and cap['filesystem'].split()[0]=='ext4' and
         cap['config']==decode((ROOT/'fixed/resources').read_bytes()),'disk')
    snap=load('policy')
    u=volume['upstream']
    engines=[d['engine'] for d in volume['daemon_facts']]
    need(len(set(engines))==2 and engines==[x['daemon'] for x in volume['owned_peers']]
         and u['before']==u['after']==u['running'] and u['before']['policy']==snap and
         u['before']['engine']==engines[1] and load('policy-removed')==snap['table']['nftables'][1]['table'],'policy')
    obs=u['policy_observations']
    need([x['phase'] for x in obs]==['before','prestart','running','after'] and
         all(x['policy']==snap and x['status']=='observed' and x['engine']==engines[1] for x in obs),'policy drift')
    plan=load('plan-policy')
    need(plan['network']==u['before']['network'] and plan['host']==snap['namespace'] and
         set(u['resolved'])=={'pypi.org','files.pythonhosted.org'},'network')
    net=volume['private_network']
    need(net['initial']==net['final']==net['before']==net['after'] and
         net['initial']['net']!=plan['host']==net['initial']['host'] and
         net['admission']['Internal'] is True and net['admission']['EnableIPv6'] is False and
         net['admission']['Options']['com.docker.network.bridge.gateway_mode_ipv4']=='isolated','private boundary')
    key='cold-before-removal.json'
    c=load(key)
    need(sha(files[key])==volume['cold_capture_sha256'] and c['cell_id']==volume['execution_id'] and
        c['run_id']==str(run) and c['commit']==commit and c['network_id']==net['id'] and
        c['proxy_id']==volume['owned_peers'][0]['id'],'capture')
    def unpack(data):return {k:base64.b64decode(b,validate=True) for k,b in data.items()}
    evidence=unpack(c['evidence'])
    cache=unpack(c['cache_payloads'])
    wheel='packaging-24.2-py3-none-any.whl'
    url='https://files.pythonhosted.org/packages/88/ef/eb23f262cca3c0c4eb7ab1933c3b1f03d021f2c48f54763065b6f0e321be/'+wheel
    urls=['https://pypi.org/simple/packaging/',url+'.metadata',url]
    w='09abb1bccd265c01f4a3aa3f7a7db064b36514d2cba19a2f694fe6150451a759'
    md='a211fceacea4e6621f4316364d2d0b7127c00de3856b8062082f9bc5957ea4db'
    need(sha(cache['files/'+wheel])==w==sha(evidence['report/downloads/'+wheel]) and
         sha(cache['files/'+wheel+'.metadata'])==md and volume['cold_seal']['files']=={wheel:w},'wheel handoff')
    events=[]
    unique=set()
    windows=[decode(x) for x in evidence['audit/request_windows.jsonl'].splitlines()]
    for row in records[4:6]:
        rid=row['execution']
        batch=[decode(x) for x in evidence['audit/executions/'+rid+'.jsonl'].splitlines()]
        first=row is records[4]
        expect=urls[:2] if v=='3.13' and first else urls
        need([e['url'] for e in batch]==expect,'request order')
        for e in batch:
            conn=e['connection']
            fresh=first or (v=='3.13' and e['url']==url)
            need((e['action'],e['integrity'])==(('fetched_and_cached','fresh_verified') if fresh else
                 ('cache_hit','hit_verified')) and e['stage']==row['stage'] and e['execution_id']==rid
                 and e['run_id']==str(run) and e['python_version']==v and e['target_id']==c['key'][0],'event')
            payload=cache[('simple/' if e['url']==urls[0] else 'files/')+e['filename']]
            need(e['bytes']==len(payload) and e['sha256']==sha(payload),'payload')
            need(conn not in unique and e['event_id'] not in unique,'duplicate')
            unique.update((conn,e['event_id']))
            a,b=[x for x in windows if x['connection']==conn]
            need(a['phase']=='open' and b['phase']=='close' and b['event_id']==e['event_id']
                 and a['execution_id']==b['execution_id']==rid,'window')
            if fresh:
                k='audit/cold/'+conn
                tls=decode(evidence[k+'.tls'])
                p=tls['peer']
                host=e['url'].split('/')[2]
                need(p['url']==e['url'] and p['tls'] in ('TLSv1.2','TLSv1.3') and
                     p['addresses']==[p['selected']]==[u['resolved'][host][0]] and
                     tls['context']['execution_id']==rid and evidence[k+'.body']==payload,'tls')
            events.append(e)
    need(len(windows)==2*len(events) and len(unique)==len(windows),'coverage')
    return dict(records=records,free=cap['available'],network_events=events)
def facts(item):
    fields={}
    for line in item['info'].splitlines():
        k,v=line.split(':',1)
        need(k not in fields,'ambiguous field')
        fields[k]=v.strip()
    return fields
def extract(sample):
    items=sample['descriptors']
    rows=[(r['kind'],facts(r)) for r in items.values()]
    programs=[(int(x['prog_id']),x['prog_tag']) for kind,x in rows if kind=='anon_inode:bpf-prog']
    links=[x for kind,x in rows if kind=='anon_inode:bpf_link']
    need(len(programs)==len(set(p for p,t in programs))==len(links)==4,'inventory')
    need(sorted(programs)==sorted((int(x['prog_id']),x['prog_tag']) for x in links),'program membership')
    need(all(p>0 and re.fullmatch('[a-f0-9]{16}',t) for p,t in programs),'program identity')
    need(all(x['link_type']=='tracing' and x['attach_type']=='24' and x['target_obj_id']=='1' for x in links),'attachment')
    for k in ('target_btf_id','link_id'):
        need(len({int(x[k]) for x in links if int(x[k])>0})==4,'unique link')
    return sorted((int(x['link_id']),int(x['prog_id']),x['prog_tag'],int(x['target_btf_id'])) for x in links)
def audit(raw,v,commit,run):
    result=review(raw,v,commit,run)
    seen=set()
    evidence=[]
    for rec in result['records']:
        name=rec['stage']
        m=decode(raw['late-'+name+'.json'])
        stage=decode(raw[name+'.json'])
        opening=decode(raw[stage['id']+'.start'])['opening']['snapshot']
        parent=stage['empty_after']
        for sample in (opening,stage['start']):
            group,file,text,at=sample['cpu_peer']
            need(group==parent['group'] and file==parent['entries'][5][1]
                 and file!=sample['entries'][5][1] and sample['entries'][5][3]<=at<=sample['entries'][6][3],
                 'live accounting identity')
            values=dict(row.split() for row in text.splitlines())
            final=dict(row.split() for row in parent['entries'][5][2].splitlines())
            need(all(0<=int(values[k])<=int(final[k]) for k in ('user_usec','system_usec','usage_usec')),
                 'live accounting limits')
        a,b=m['before_workload'],m['after_teardown']
        need(a['identity']==b['identity'] and a['identity']['exe']==m['reader_sha256']==
             '8ef1b9101dfc15676f1cb865b7ea1793aac113205ca054927866e1556cb2f506','rebuilt reader')
        need(m['bound_ns']<=a['begin']<a['end']<stage['released']<stage['checked']<
             m['cell_released_ns']<=b['begin']<b['end']<=m['signal_ns'],'lifecycle order')
        links=extract(a)
        need(links==extract(b),'endpoints changed')
        for k,ident in [('process',(a['identity']['pid'],a['identity']['birth'])),
                        *[('link',x[0]) for x in links],*[('prog',x[1]) for x in links]]:
            need((k,ident) not in seen,'reused identity')
            seen.add((k,ident))
        roles=bind(m,decode(raw['kernel-targets.json']),links)
        evidence.append(dict(stage=name,execution=m['execution'],links=links,reader=a['identity'],
                        callback_links=roles,leaf=m['group'][1],host_reader=m['host_reader'],
                        object_sha256=m['fixture_sha256'],compiler=m['abi']['clang'],header=m['abi']['header_sha256'],
                        raw_sha256=sha(raw['late-'+name+'.json'])))
    need(len(evidence)==10,'stage coverage')
    return dict(version=v,observations=evidence,resource=result['records'],
                network=result['network_events'],capacity=result['free'],
                terminal='INCONCLUSIVE',measurement_validity='review',production_eligible=False)


VERSIONS=('3.11','3.12','3.13')


def contents(root):
    need(root.is_dir() and not root.is_symlink(),'artifact directory')
    files={}
    size=0
    for p in root.rglob('*'):
        need(not p.is_symlink(),'artifact link')
        if p.is_dir():
            continue
        key=p.relative_to(root).as_posix()
        need(p.is_file() and p.stat().st_nlink==1 and key.isprintable() and '\\' not in key,'artifact path')
        size+=p.stat().st_size
        need(size<64*1024**2 and len(files)<8192,'artifact size')
        files[key]=p.read_bytes()
    need(bool(files),'artifact empty')
    return files


def manifest(files):
    return sha(wire({k:sha(v) for k,v in files.items()}))


def intake(root,identity,pins):
    need(identity['attempt']=='1' and re.fullmatch('[a-f0-9]{40}',identity['commit'])
         and re.fullmatch('[1-9][0-9]*',identity['run_id']),'run')
    need(set(pins)=={'v'+v.replace('.','') for v in VERSIONS} and
         {p.name for p in root.iterdir()}=={'synthetic-dual-'+v for v in VERSIONS},'matrix')
    seen=set()
    results=[]
    for v in VERSIONS:
        raw=contents(root/('synthetic-dual-'+v))
        pin=decode(pins['v'+v.replace('.','')])
        need(pin['version']==v and pin['identity']==identity and pin['files']==manifest(raw)
             and re.fullmatch('[1-9][0-9]*',pin['artifact']) and re.fullmatch('[a-f0-9]{64}',pin['digest']),
             'job output binding')
        result=audit(raw,v,identity['commit'],int(identity['run_id']))
        for token in (
                      pin['artifact'],pin['digest'],decode(raw['volume'])['execution_id'],
                      *(r['execution'] for r in result['resource'])):
            need(token not in seen,'cross-job reuse')
            seen.add(token)
        results.append(dict(result,source=pin))
    return dict(scope='synthetic',identity=identity,production_eligible=False,
                independent_authority=False,terminal='INCONCLUSIVE',controls=results)


if __name__=='__main__':
    identity=dict(commit=os.environ['GITHUB_SHA'],run_id=os.environ['GITHUB_RUN_ID'],
                  attempt=os.environ['GITHUB_RUN_ATTEMPT'])
    temp=Path(os.environ['RUNNER_TEMP'])
    if sys.argv[1:]==['seal']:
        v=os.environ['FIXTURE_PYTHON']
        need(v in VERSIONS,'version')
        pin=dict(identity=identity,version=v,artifact=os.environ['ARTIFACT_ID'],
                 digest=os.environ['ARTIFACT_DIGEST'],files=manifest(contents(temp/'dual')))
        with open(os.environ['GITHUB_OUTPUT'],'a') as f:
            print('v'+v.replace('.','')+'='+wire(pin).decode(),file=f)
    else:
        need(sys.argv[1:]==['review'],'operation')
        report=intake(temp/'controls',identity,decode(os.environ['TRIAL_OUTPUTS']))
        report['rebuild']=rebuild(temp/'controls',report['controls'])
        with (temp/'control-review.json').open('xb') as f:
            f.write(wire(report))
