"""Isolated engineering probe. Loopback or isolated bridge. No installing or importing downloads."""
import json,time,base64
from pathlib import Path
from request_window import require,canonical,snapshot


def proxy(doc,control):
    from stage2_framework.layer_b_proxy import start_layer_b_proxy
    base=Path('/journal')
    path=control/'context'
    import os
    host=os.environ.get('FIXTURE_PROXY_BIND','127.0.0.1')
    require(host in ('127.0.0.1','172.30.0.2'),'bind')
    server,thread,port=start_layer_b_proxy(base/'cache',base/'events',host=host,port=18080,context_file=path)
    try:
        print('ready',flush=True)
        for i,identity in enumerate(doc['bindings']):
            end=time.monotonic()+90
            while not (control/('done'+str(i))).exists():
                require(time.monotonic()<end,'host finish timeout')
                time.sleep(.05)
            require((control/('done'+str(i))).read_bytes()==canonical(identity),'completion identity')
            ctx=snapshot(path)[0]
            require(all(ctx[k]==v for k,v in identity.items()),'phase drift')
            events=(base/'executions'/(identity['execution_id']+'.jsonl')).read_text().splitlines()
            for raw in events:
                e=json.loads(raw)
                if e['action']=='fetched_and_cached':
                    key=e['connection']
                    tls=json.loads((base/'cold'/(key+'.tls')).read_bytes())
                    print(json.dumps([ctx,key,tls['peer'],e['sha256']]),flush=True)
            if i==1:
                for f in sorted(base.rglob('*')):
                    if f.is_file() and 'cache' not in f.relative_to(base).parts:
                        print('audit '+json.dumps([str(f.relative_to(base)),base64.b64encode(f.read_bytes()).decode()]),flush=True)
            print('closed-'+str(i),flush=True)
        from isolated_transfer import wait_shutdown,digest
        wait_shutdown(control,digest(canonical(doc)))
        require(thread.is_alive(),'proxy ended before shutdown')
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


CLIENT="""
import json,sys,subprocess,base64,hashlib
from pathlib import Path
d=Path('/mnt/stage2_report')
r=subprocess.run(sys.argv[1:],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=40)
print(json.dumps(dict(code=r.returncode,output=base64.b64encode(r.stdout).decode(),
    files={str(f.relative_to(d)):base64.b64encode(f.read_bytes()).decode() for f in d.rglob('*') if f.is_file()})))
sys.exit(r.returncode)
"""


def target(root,ids,image,i,record,bridge=None):
    from handoff_trial import docker
    from cold_target import NAME,build
    from transfer_mounts import target_admission
    from cold_sidecar import client_command
    from rehearsal import IMAGES
    if not i:
        cache=root/'input'
        cache.mkdir()
        cache.chmod(0o755)
        (cache/NAME).write_bytes(build())
        (cache/NAME).chmod(0o444)
    identity=record['cold_manifest']['bindings'][i]
    r=dict(record,**identity)
    old=record['proxy_ip']
    args=client_command(r)[1:]
    ip='172.30.0.2' if bridge else '127.0.0.1'
    args=[ip if a==old else a.replace('http://'+old+':18080/','http://'+ip+':18080/') for a in args]
    require(args[0]=='python' and '--only-binary=:all:' in args and
            (('install' in args and '--dry-run' in args) if not i else 'download' in args),'command')
    network=bridge or 'container:'+ids['private']
    tmp=':rw,noexec,nodev,nosuid,size=16777216,uid=65534,gid=65534,mode=0700'
    from mailbox_bridge import EMPTY_PROXY,proxy_guard
    cid=docker('create','--pull=never',*EMPTY_PROXY,'--network='+network,
        *(['--dns=127.0.0.1','--ip=172.30.0.'+str(3+i)] if bridge else []),'--read-only','--ipc=none',
        '--cap-drop=ALL','--security-opt=no-new-privileges','--user=65534:65534',
        '--pids-limit=128','--memory=512m','--memory-swap=512m','--cpus=2',
        '--tmpfs=/tmp'+tmp,'--tmpfs=/mnt/stage2_report'+tmp,
        '--volume='+str(root/'input')+':/mnt/cache:ro',image,'python','-ISB','-c',CLIENT,*args)
    ids['client'+str(i)]=cid
    info,=json.loads(docker('inspect',cid))
    target_admission(root,info)
    proxy_guard(info)
    h=info['HostConfig']
    require(h['NetworkMode']==network and h['ReadonlyRootfs'] and not h['Privileged']
            and h['CapDrop']==['ALL'] and not h['CapAdd'] and 'no-new-privileges' in h['SecurityOpt']
            and info['Image']==image and info['Config']['User']=='65534:65534'
            and len(info['Mounts'])==1 and info['Mounts'][0]['Source']==str(root/'input')
            and info['Mounts'][0]['RW'] is False,'pip confinement')
    docker('start',cid)
    if bridge:
        from mailbox_bridge import observe
        observe(bridge,{ids['private']:2,cid:3+i})
    code=docker('wait',cid)
    output=docker('logs',cid)
    state=json.loads(docker('inspect','-f','{{json .State}}',cid))
    print(json.dumps(dict(client=cid,command=args,network=network,mounts=info['Mounts'],state=state,output=output)),flush=True)
    require(code=='0' and not state['OOMKilled'],'pip failed')
    return {k:base64.b64decode(v,validate=True) for k,v in json.loads(output)['files'].items()}


def review(doc,history,audit,outputs,bridge=None):
    from cold_review import check_objects,verify_report
    from cold_target import NAME,build
    from onefile import pinned
    rows=[]
    windows=[json.loads(line) for line in audit['request_windows.jsonl'].splitlines()]
    bindings=doc['bindings']
    keys=set()
    for identity,raw in zip(bindings,history,strict=True):
        events=[json.loads(line) for line in audit['executions/'+identity['execution_id']+'.jsonl'].splitlines()]
        for e in events:
            pair=[w for w in windows if w['connection']==e['connection']]
            require([w['phase'] for w in pair]==['open','close'] and pair[-1]['event_id']==e['event_id']
                    and all(w['execution_id']==identity['execution_id'] for w in pair)
                    and all(e[k]==v for k,v in identity.items()) and e['connection'] not in keys,'window binding')
            keys.add(e['connection'])
        rows.append(dict(context=json.loads(raw),events=events,proxy_during={'target':{'address':'172.30.0.'+str(3+len(rows)) if bridge else '127.0.0.1'}}))
    require(len(windows)==2*len(keys),'extra window')
    expected,windows,audits,seen=check_objects(rows,bindings,lambda path:audit[path[6:]])
    require(expected=={'audit/'+name for name in audit if name.startswith('cold/')},'object inventory')
    require(set(outputs[0])=={'pip_report.json'},'report inventory')
    verify_report(outputs[0]['pip_report.json'],'172.30.0.2' if bridge else '127.0.0.1',bindings[0]['python_version'],windows,audits)
    url=pinned(False)[0]
    require(outputs[1]=={'downloads/'+NAME:build(),'downloads/'+url.split('/')[-1]:seen[url]},'download inventory')
    print(json.dumps(dict(pip_verified=True,requests=len(keys))))
