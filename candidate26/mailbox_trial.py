"""Local synthetic Docker replay. Requires a reviewed local image, never pull."""
import os,sys,time,json,base64,re,tempfile,zipfile
from pathlib import Path
from handoff_trial import docker
from mailbox_bridge import EMPTY_PROXY,proxy_guard
from transfer_mounts import provision,binds,check
from transfer_host import Windows
from cold_control import CLIENTS
from isolated_transfer import ROUTES,digest,canonical,require


def trial(image,record,version=None,pip=False,bridge=None):
    require(re.fullmatch('sha256:[0-9a-f]{64}',image),'image')
    doc=record['cold_manifest']
    pin=digest(canonical(doc))
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve()
        code=[]
        executable='/usr/bin/python3.13'
        if version:
            from rehearsal import IMAGES
            ref=IMAGES[version]
            meta,=json.loads(docker('image','inspect',ref))
            require(meta['Id']==image and meta['Os']=='linux' and meta['Architecture']=='amd64'
                    and ref in meta['RepoDigests'] and record['image']==ref
                    and doc['bindings'][0]['python_version']==version,'frozen image')
            app=root/'app'
            app.mkdir()
            app.chmod(0o755)
            hashes={}
            for module in 'mailbox_replay isolated_transfer cold_control cold_review cold_target onefile index_evidence request_window cold_sidecar cache_admission'.split():
                name=module+'.py'
                payload=Path(__file__).with_name(name).read_bytes()
                (app/name).write_bytes(payload)
                (app/name).chmod(0o444)
                hashes[name]=digest(payload)
            from rehearsal import extract,verify
            from isolated_transfer import install_private
            release=root/'release'
            extract(release)
            verify(release)
            tree=release/'package/src'
            install_private(tree)
            (app/'stage2_framework').mkdir()
            (app/'stage2_framework').chmod(0o755)
            for name in ('mailbox_http.py','cold_sidecar.py','stage2_framework/__init__.py',
                         'stage2_framework/layer_b_proxy.py','stage2_framework/proxy_audit.py'):
                payload=(Path(__file__).with_name(name) if name=='mailbox_http.py' else tree/name).read_bytes()
                (app/name).chmod(0o600) if (app/name).exists() else None
                (app/name).write_bytes(payload)
                (app/name).chmod(0o444)
                hashes[name]=digest(payload)
            if pip:
                payload=Path(__file__).with_name('pip_mailbox.py').read_bytes()
                (app/'pip_mailbox.py').write_bytes(payload)
                (app/'pip_mailbox.py').chmod(0o444)
                hashes['pip_mailbox.py']=digest(payload)
            code=[str(app)+':/app:ro']
            executable='/usr/local/bin/python'
            print(json.dumps(dict(ref=ref,identity=image,version=version,source=hashes)),flush=True)
        daemon,=[d.parent for d in Path('/proc').glob('[0-9]*/comm') if d.read_text().strip()=='dockerd']
        mapping=[list(map(int,line.split())) for line in (daemon/'uid_map').read_text().splitlines()]
        print(json.dumps(dict(image=image,mapping=mapping,pin=pin)),flush=True)
        q,p,control=provision(root,mapping)
        host=Windows(root,doc)
        fixture=root/'fixture'
        fixture.mkdir()
        fixture.chmod(0o755)
        pairs={}
        for k,v in record['evidence'].items():
            if k.endswith('.tls'):
                peer=json.loads(base64.b64decode(v))['peer']
                pairs[peer['url']]=(peer,base64.b64decode(record['evidence'][k[:-4]+'.body']))
        for i,(url,_) in enumerate(ROUTES):
            peer,body=pairs[url]
            for suffix,data in [('',body),('.json',canonical(peer))]:
                f=fixture/(str(i)+suffix)
                f.write_bytes(data)
                f.chmod(0o444)
        ids={}
        try:
            for role in ('upstream','private'):
                extra=['--volume='+str(fixture)+':/fixture:ro'] if role=='upstream' else [
                    '--tmpfs=/journal:rw,noexec,nodev,nosuid,size=4194304,uid=65534,gid=65534,mode=0700']
                net=bridge if role=='private' and bridge else 'none'
                if net!='none':
                    extra+=['--dns=127.0.0.1','--ip=172.30.0.2','--env=FIXTURE_PROXY_BIND=172.30.0.2']
                cid=docker('create','--pull=never',*EMPTY_PROXY,'--network='+net,'--read-only','--ipc=none',
                    '--cap-drop=ALL','--security-opt=no-new-privileges','--user=65534:65534',
                    '--pids-limit=32','--memory=128m','--memory-swap=128m','--cpus=1',
                    *['--volume='+m for m in binds(root,role)],*extra,*['--volume='+m for m in code],image,executable,
                    '-ISB','-c',"import sys;sys.path.insert(0,'/app');import mailbox_replay",role,pin,*([CLIENTS[version][0]] if version else []))
                ids[role]=cid
                info,=json.loads(docker('inspect',cid))
                check(root,role,info)
                proxy_guard(info)
                h=info['HostConfig']
                require(info['Image']==image and info['Config']['User']=='65534:65534'
                    and h['NetworkMode']==net and h['ReadonlyRootfs'] and not h['Privileged']
                    and h['CapDrop']==['ALL'] and not h['CapAdd'] and 'no-new-privileges' in h['SecurityOpt']
                    and sorted(h['Binds'])==sorted(binds(root,role)+code+([extra[0][9:]] if role=='upstream' else [])),'inspect')
                print(json.dumps(dict(role=role,id=cid,mounts=info['Mounts'],network=h['NetworkMode'],
                    readonly=h['ReadonlyRootfs'],user=info['Config']['User'],caps=h['CapDrop'])),flush=True)
            docker('start',*ids.values())
            outputs=[]
            if pip:
                from pip_mailbox import target
                from isolated_transfer import once
                until=time.monotonic()+12
                while 'ready' not in docker('logs',ids['private']).splitlines():
                    require(time.monotonic()<until,'proxy readiness')
                    time.sleep(.1)
            from contextlib import ExitStack
            peers={}
            spans=[]
            with ExitStack() as stack:
                if pip:
                    sys.path.insert(0,str(Path(__file__).resolve().parent/'predelete'))
                    from proxy_lifetime import monitor,confirm_live,removed,validate
                    for role in ('private','upstream'):
                        peers[role]=stack.enter_context(monitor(docker,ids[role],image))
                for i,identity in enumerate(doc['bindings']):
                    begin=time.monotonic_ns()
                    with host.phase(doc,identity):
                        if pip:
                            outputs.append(target(root,ids,image,i,record,bridge))
                            once(control,'done'+str(i),canonical(identity),host_readonly=True)
                        end=time.monotonic()+14
                        while 'closed-'+str(i) not in docker('logs',ids['private']).splitlines():
                            require(time.monotonic()<end and docker('inspect','-f','{{.State.Running}}',ids['private'])=='true','client stopped')
                            time.sleep(.1)
                    spans.append(dict(start=begin,end=time.monotonic_ns(),identity=identity))
                if pip:
                    for peer in peers.values():confirm_live(docker,peer)
                    require(host.index==2 and not os.path.lexists(control/'context'),'active phase')
                    once(control,'shutdown',canonical(dict(manifest=pin,action='stop')),host_readonly=True)
            for cid in ids.values():
                require(docker('wait',cid)=='0','worker exit')
                print(docker('inspect','-f','{{json .State}}',cid))
            observations=[]
            audit={}
            for line in docker('logs',ids['private']).splitlines():
                if line.startswith('audit '):
                    name,b64=json.loads(line[6:])
                    require(name not in audit,'duplicate audit')
                    audit[name]=base64.b64decode(b64,validate=True)
                    continue
                if line.startswith(('closed-','http ','ready')):continue
                ctx,key,peer,sha=json.loads(line)
                expected,body=pairs[ROUTES[len(observations)][0]]
                require(peer==expected and sha==digest(body),'private capture')
                observations.append((ctx,key,peer,body))
                print(line)
            receipt=host.finish(doc,observations)
            if pip:
                from pip_mailbox import review
                review(doc,host.history,audit,outputs,bridge)
            for directory in (q,p):
                for f in sorted(directory.iterdir()):
                    require(os.access(f,os.R_OK) and not os.access(f,os.W_OK) and not f.stat().st_mode&7,'archive access')
                    print(json.dumps(dict(path=str(f.relative_to(root)),raw=base64.b64encode(f.read_bytes()).decode())))
            print(json.dumps(dict(receipt=receipt)))
        finally:
            errors=[]
            for cid in reversed(list(ids.values())):
                try:
                    print(docker('logs',cid))
                except Exception as exc:errors.append(str(exc))
                try:require(docker('rm','-f',cid)==cid,'remove')
                except Exception as exc:errors.append(str(exc))
            require(not errors and not set(ids.values()).intersection(docker('ps','-aq','--no-trunc').splitlines()),'cleanup')
            print(json.dumps(dict(removed=list(ids.values()))))
        if pip:
            for peer in peers.values():
                removed(docker,peer)
                validate(peer,spans[0]['start'],spans[-1]['end'])
            print('lifetime '+json.dumps(dict(peers=peers,spans=spans,transfer=receipt,
                mode='single-daemon-synthetic',production_eligible=False)),flush=True)


if __name__=='__main__':
    path=Path(sys.argv[2])
    require(digest(path.read_bytes())=='71a4b66bc8e2ab09aa8b3221bb99b827cc3bcd07b8e27ce3d36b1d7c24573d01','pin')
    version=None
    image=sys.argv[1]
    if image in ('3.11','3.12','3.13'):
        from rehearsal import IMAGES
        version=image
        image=docker('image','inspect','-f','{{.Id}}',IMAGES[version])
    from contextlib import nullcontext
    from mailbox_bridge import isolated
    require(sys.argv[3:] in ([],['--pip'],['--bridge']),'unknown mode')
    with zipfile.ZipFile(path) as z, (isolated() if sys.argv[3:]==['--bridge'] else nullcontext()) as bridge:
        trial(image,json.loads(z.read('cold-probe/'+(version or '3.13')+'.json')),version,bool(sys.argv[3:]),bridge)
