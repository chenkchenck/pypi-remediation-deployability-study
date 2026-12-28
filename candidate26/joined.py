"""Nine real runner stages with two internal-network stages. No public route or external wheels."""
import base64,hashlib,json,os,tempfile,uuid,zipfile,stat
from pathlib import Path
from rehearsal import prepare,IMAGES,check,stages
from cell26 import execute,fingerprint,base
from runtime26 import cmd
import proxy_contract,report_guard
import dependency_chain as chain
import request_window,cache_admission,launch_env
from stage_review import review_stage

NET={'dependency_resolution','dependency_acquisition'}
DEP='fixture-1-py3-none-any.whl'
DEPSHA='921c97e25521a06404038c2712fac80266a90e990304ab8b6b83b52e8995dc4a'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(path):
    prefix='consumer-1.dist-info/'
    files={'consumer.py':'import fixture\nassert fixture.VALUE == 1\n',
           prefix+'METADATA':'Metadata-Version: 2.1\nName: consumer\nVersion: 1\nRequires-Dist: fixture==1\n\n',
           prefix+'WHEEL':'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    files[prefix+'RECORD']=''.join(k+',,\n' for k in [*files,prefix+'RECORD'])
    with zipfile.ZipFile(path,'x') as z:
        for name,data in files.items():z.writestr(zipfile.ZipInfo(name),data)


def capture(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(fd)
        check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<65536,'fixture log')
        data=f.read(65536)
        check(len(data)==s.st_size,'log changed')
        return data


def verified_cache(directory,sidecar):
    # The proxy owns its private metadata. Only payloads are input to
    # the framework's offline_cache_files integrity interface.
    check({p.name for p in directory.iterdir()}=={DEP,DEP+'.sha256'},'cache inventory')
    actual=sha(capture(directory/DEP))
    data=json.loads(base64.b64decode(sidecar,validate=True),object_pairs_hook=report_guard.unique)
    check(actual==DEPSHA and data==dict(sha256=actual,source_urls=['https://files.pythonhosted.org/'+DEP]),
          'dependency identity')
    return {DEP:actual}


def audit_bytes(raw,r):
    events=[json.loads(line) for line in raw.splitlines()]
    action='fetched_and_cached' if r['stage']=='dependency_resolution' else 'cache_hit'
    check([e['url'] for e in events]==['https://pypi.org/simple/fixture/','https://files.pythonhosted.org/'+DEP],
          'unexpected upstream')
    check(all(e['action']==action and all(e[k]==r[k] for k in
          ('stage','target_id','execution_id','python_version','run_id')) for e in events),'audit binding')
    check(events[1]['sha256']==DEPSHA and len({e['event_id'] for e in events})==2,'dependency integrity')
    return events


def exercise(temp,root,cell,v,image,ip,net):
    from stage2_framework.host_runner import ContainerSandboxRunner
    from stage2_framework.sandbox_runner import SandboxConfig
    from stage2_framework.proxy_audit import execution_audit_log_path
    cache=root/'proxy'
    import offline_snapshot
    offline_snapshot.seal(root/'empty',{},{})
    sizes={}
    target_dir=root/'inputs'
    path=target_dir/'consumer-1-py3-none-any.whl'
    with path.open('xb') as out:
        out.write(chain.wheel('consumer'))
        os.fchmod(out.fileno(),0o444)
    check(sha(capture(path))==chain.TARGET,'consumer pin')
    target=dict(target_id=cell['target_id'],canonical_name='consumer',canonical_version='1',
                artifact_filename=path.name,artifact_sha256=sha(path.read_bytes()))
    cell.update(target=target,target_b64=base64.b64encode(path.read_bytes()).decode())
    url='http://'+ip+':18080'
    local=temp/str(v)
    local.mkdir()
    offline=SandboxConfig('ephemeral_vm_docker',image.split('@')[1],v,memory_mb=4096)
    online=SandboxConfig('ephemeral_vm_docker',image.split('@')[1],v,memory_mb=4096,
                         proxy_url=url+'/simple/',internal_network_name=net)

    def adapter(args,timeout):
        check(timeout==180 and args[:3]==['docker','run','--rm'],'command')
        opts=args[:args.index(image)]
        inner=args[args.index(image)+1:]
        network=net if active else 'none'
        check([x for x in opts if x.startswith('--network=')]==['--network='+network],'network')
        extra=['--volume='+str(target_dir)+':/mnt/cache:ro','--env=PIP_DISABLE_PIP_VERSION_CHECK=1']
        if active:
            r['proxy_before']=proxy_contract.inspect(r,root)
            proxy_contract.pin_cell(cell,r['proxy_before'])
            ctx=json.loads((cache/'context').read_bytes())
            check(ctx['active'] and ctx['execution_id']==r['execution_id'],'context')
            r['context']=ctx
            extra+=launch_env.proxy_options(opts,ip)
        else:
            snapshot=root/('offline' if stage in stages[6:] else 'empty')
            r['offline_before']=offline_snapshot.verify(snapshot,offline_hashes,sizes)
            extra+=['--env=PIP_NO_INDEX=1','--env=PIP_FIND_LINKS=/mnt/offline_cache',
                    '--volume='+str(snapshot)+':/mnt/offline_cache:ro']
        r['cache_sources']={'/mnt/cache':str(target_dir)}
        if not active:
            r['cache_sources']['/mnt/offline_cache']=str(snapshot)
        r['launch']=extra+[image,*inner]
        if stage=='dependency_resolution':
            report_guard.before(root/'report',r)
        proc=execute(root,r,r['launch'],network,lifetime_image=image)
        from host_intervals import partition
        r["host_seconds"]=partition(r)
        from scope_binding import Scope
        Scope('systemd',r['parent_watch']['parent']).check_joined(r)
        check(r['created_environment']['image_id']==r['image_id'],'environment image drift')
        proc.oom_killed=r['state']['OOMKilled']
        if active:
            r['proxy_after']=proxy_contract.inspect(r,root)
            log=execution_audit_log_path(root/'audit',r['execution_id'])
            raw=capture(log)
            r['event_log_b64']=base64.b64encode(raw).decode()
            r['events']=chain.events(raw,r)
            expected='fresh_verified' if stage=='dependency_resolution' else 'hit_verified'
            check(all(e['integrity']==expected for e in r['events']),'pre-serve integrity')
            observed=capture(root/'audit/request_windows.jsonl')
            request_window.review(observed,[item for item in cell['records'] if item['stage'] in NET])
            r['window_prefix_sha256']=sha(observed)
            dest=execution_audit_log_path(local/'audit',r['execution_id'])
            check(dest.stat().st_size==0,'audit collision')
            with dest.open('ab') as f:f.write(raw)
        if stage=='dependency_resolution' and not proc.returncode:
            data=report_guard.collect(root/'report',r,target,v)
            dest=runner._execution_report_dir(target,cfg,r['execution_id'])/'pip_report.json'
            with dest.open('xb') as f:f.write(data)
        if not active:
            r['offline_after']=offline_snapshot.verify(snapshot,offline_hashes,sizes)
        return proc

    runner=ContainerSandboxRunner('docker',target_dir,root/'offline',site_base_dir=local/'site',
        report_base_dir=local/'reports',image_ref_map=IMAGES,proxy_context_file=cache/'context',
        run_id=cell['run_id'],proxy_audit_dir=local/'audit',exec_fn=adapter,execution_id_factory=lambda:r['execution_id'])
    # The frozen pipeline drives calls and transitions. Only the resolution
    # and acquisition stages may use the internal synthetic TLS network.
    offline_hashes={}
    r=stage=cfg=active=None
    def perform(requested,task,offline_mode):
        nonlocal r,stage,cfg,active
        stage=requested
        check(len(cell['records'])<len(stages) and stages[len(cell['records'])]==stage,'stage order')
        check(offline_mode is (stage in stages[6:]),'framework offline request')
        active=stage in NET
        cfg=online if active else offline
        r={k:cell[k] for k in ('run_id','attempt','commit','image','target_id','fingerprint','synthetic')}
        r.update(stage=stage,verify_joined_env=True,expected_loop=cell["loop"],python_version=v,admission_probe=True,execution_id=uuid.uuid4().hex)
        if active:
            r.update(isolated_tls_fixture=True,joined_cell=cell['cell_id'],proxy_id=cell['proxy_id'],
                     network_id=cell['network_id'],proxy_ip=ip)
        cell['records'].append(r)
        r['requested_offline']=offline_mode
        import installed_chain
        if stage=='build_and_installation':
            installed_chain.capture(cell,root,r,'before')
        result=runner.run_stage(stage,task,cfg,offline_mode=not active)
        r['result']=dict(success=result.success,exit_code=result.exit_code,execution_id=result.execution_id,
                         denied=list(result.network_denied_events),audit=result.audit_status,
                         report_status=result.report_parse_status,deps=result.resolved_dependencies)
        check(result.execution_id==r['execution_id'],'stage identity')
        if stage in ('build_and_installation','import_smoke_test') and result.success:
            installed_chain.capture(cell,root,r,'installed' if stage=='build_and_installation' else 'imported')
        if stage=='dependency_resolution' and result.success:
            chain.resolution(r['report'],result.resolved_dependencies,ip)
        if active:
            check(not json.loads((cache/'context').read_bytes())['active'],'stale context')
        if stage=='dependency_acquisition' and result.success:
            logs=[item['events'] for item in cell['records'] if item['stage'] in NET]
            cell['cache_before_install']=chain.cache(cache,chain.sidecars(cell['proxy_id']),logs)
            captured=cell['cache_before_install']['payloads']
            payloads={name:base64.b64decode(captured['files/'+name],validate=True)
                      for name in chain.PINS}
            sizes.update(offline_snapshot.seal(root/'offline',chain.PINS,payloads))
            offline_hashes.update(chain.PINS)
            cell['offline_hashes']=dict(offline_hashes)
        return result

    class Routed:
        def run_stage(self,stage,target,cfg,offline_mode=False):
            check(cfg is online and target['target_id']==cell['target_id'],'pipeline binding')
            return perform(stage,target,offline_mode)

    from stage2_framework.pipeline import run_target_in_environment
    cell['pipeline']=run_target_in_environment(dict(target,artifact_group='wheel',design_weight=1),
        online,Routed(),path.name,target['artifact_sha256'],offline_cache_files=offline_hashes)
    from pipeline_export import validate
    validate(cell,stages,chain.PINS)
    offline_snapshot.review(cell["records"],stages,chain.PINS,cell["loop"])
    check(not (root/'audit/unassociated_events.jsonl').exists(),'unassociated events')
    logs=[item['events'] for item in cell['records'] if item['stage'] in NET]
    cell['cache_after_install']=chain.cache(cache,chain.sidecars(cell['proxy_id']),logs)
    check(cell['cache_after_install']==cell['cache_before_install'],'cache drift')


def run(temp,wheel,v,image,out):
    uid=uuid.uuid4().hex
    name='fixture26-'+uid
    cell=dict(synthetic=True,production_eligible=False,cell_id=uid,target_id='synthetic-'+uid,
              run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
              commit=os.environ['GITHUB_SHA'],fingerprint=fingerprint,image=image,records=[],
              key=['synthetic-'+uid,v,'linux/amd64'],complete=False)
    check(cell['attempt']=='1' and sha(wheel.read_bytes())==DEPSHA,'fixture identity')
    from network_cell import isolated

    def assess(cell):
        from pipeline_export import verify_journal
        verify_journal(cell)
        cell['reviews']=[review_stage(r,cell['cleanup']) for r in cell['records']]
        check(all(r['measurement_validity']=='INCONCLUSIVE' for r in cell['reviews']),'measurement anomaly')
        cell['complete']=True

    with isolated(cell,name,out/(v+'.json'),assess) as root:
        cache=root/'proxy'
        audit=root/'audit'
        cmd('sudo','install','-d','-m','755','-o',str(os.getuid()),cache,root/'inputs',root/'empty',root/'offline')
        cmd('sudo','install','-d','-m','755','-o','65534','-g','65534',audit,cache/'simple',cache/'files')
        cell['proxy_source']={k:sha((temp/'proxy-src'/k).read_bytes()) for k in
                              ('stage2_framework/layer_b_proxy.py','request_window.py','cache_admission.py')}
        origin=cache/'fixture'
        origin.mkdir()
        (origin/DEP).write_bytes(wheel.read_bytes())
        data=chain.wheel('bridge')
        check(sha(data)==chain.PINS[chain.BRIDGE],'bridge pin')
        (origin/chain.BRIDGE).write_bytes(data)
        cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=files.pythonhosted.org',
            '-addext','subjectAltName=DNS:files.pythonhosted.org,DNS:pypi.org',
            '-keyout',origin/'key','-out',origin/'cert')
        (origin/'key').chmod(0o644)
        peer=cell['proxy_id']=cmd('docker','create','--network='+name,'--user=65534:65534','--read-only',
            '--ipc=none','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=32','--memory=256m',
            '--add-host=files.pythonhosted.org:127.0.0.1','--add-host=pypi.org:127.0.0.1',
            '--env=SSL_CERT_FILE=/origin/cert','-v',str(temp/'proxy-src')+':/src:ro',
            '-v',str(cache)+':/cache:ro','-v',str(origin)+':/origin:ro',
            '-v',str(base/'joined_origin.py')+':/origin.py:ro','-v',str(cache/'files')+':/cache/files:rw',
            '-v',str(cache/'simple')+':/cache/simple:rw','-v',str(audit)+':/audit:rw','-w','/src',
            image,'python','-B','/origin.py','--cache-dir','/cache','--audit-log','/audit/log',
            '--context-file','/cache/context')
        try:
            created,=json.loads(cmd('docker','inspect',peer))
            cell['proxy_environment']=launch_env.inspect_created(created,dict(image=image,python_version=v),peer,proxy=True)
            cmd('docker','start',peer)
            proxy_contract.ready(peer)
            ip=json.loads(cmd('docker','inspect',peer))[0]['NetworkSettings']['Networks'][name]['IPAddress']
            cell['proxy_ip']=ip
            check(not list((cache/'files').iterdir()) and not list((cache/'simple').iterdir()),'cold start')
            exercise(temp,root,cell,v,image,ip,name)
        finally:
            try:
                cell['proxy_logs']=cmd('docker','logs',peer)
                cell['audit_raw']={str(p.relative_to(audit)):base64.b64encode(capture(p)).decode()
                                   for p in audit.rglob('*.jsonl')}
            finally:
                cmd('docker','rm','-f',peer)
                check(not cmd('docker','ps','-aq','--no-trunc','--filter','id='+peer),'residual proxy')
                cell['proxy_removed']=True
                final={str(p.relative_to(audit)):base64.b64encode(capture(p)).decode()
                       for p in audit.rglob('*.jsonl')}
                cell['audit_final']=final
                check(final==cell['audit_raw'],'audit changed at shutdown')
                for r in cell['records']:
                    if r.get('proxy_id')==peer:r['proxy_removed']=True


        from runtime26 import policy
        log=next(r["events"] for r in cell["records"] if r["stage"]=="dependency_resolution")
        entries=[(*chain.sources()[e["url"]],e["bytes"]) for e in log]
        check(len(entries)==len(chain.sources()),"archive coverage")
        cell["transfer_archive"]=chain.archive_transfers(cache,out/cell["cell_id"],entries,policy["host_reserve"])

if __name__=='__main__':
    out=Path(os.environ['RUNNER_TEMP'])/'joined'
    out.mkdir()
    with tempfile.TemporaryDirectory() as d:
        temp=Path(d)
        wheel=prepare(temp)
        import shutil
        shutil.copytree(temp/'release/package/src',temp/'proxy-src')
        request_window.install(temp/'proxy-src')
        cache_admission.install(temp/'proxy-src')
        for v,image in IMAGES.items():
            cmd('docker','pull','--platform','linux/amd64',image)
            run(temp,wheel,v,image,out)
        from pipeline_export import export
        export(temp,out,IMAGES,stages,chain.PINS)
