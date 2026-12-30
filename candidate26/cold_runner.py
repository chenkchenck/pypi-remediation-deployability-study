"""Engineering-only nine-stage path and byte probe. Synthetic control only, no production result or grant."""
import base64,json,os,uuid,re,stat,time
from datetime import datetime,timezone
from pathlib import Path
from cell26 import execute,fingerprint,cmd
from cold_sidecar import manifest,attachment,client_command,network_name
from cold_target import NAME,build
import cold_cache,cold_target,report_guard
from request_window import canonical,review,unique,require
from public_probe import SERVER,snapshot,ready,quiet_parent,review_resources
from rehearsal import IMAGES
from network_cell import isolated
from onefile import pinned
from index_evidence import digest


def plan(version):
    cell=uuid.uuid4().hex
    ids=[dict(execution_id=uuid.uuid4().hex,run_id=os.environ['GITHUB_RUN_ID'],
              python_version=version,target_id='synthetic-'+cell,stage=s)
         for s in ('dependency_resolution','dependency_acquisition')]
    doc=manifest(cell,ids)
    common=dict(synthetic=True,production_eligible=False,admission_probe=True,
                commit=os.environ['GITHUB_SHA'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
                fingerprint=fingerprint,image=IMAGES[version],cold_manifest=doc)
    require(common['attempt']=='1' and re.fullmatch('[0-9a-f]{40}',common['commit']),'run identity')
    return dict(common,cell_id=cell,run_id=ids[0]['run_id'],records=[],
                key=[ids[0]['target_id'],version,'linux/amd64'],complete=False)


def stages(cell,root,src):
    cache=root/'proxy'
    doc=cell['cold_manifest']
    peer=cell['proxy_id']
    net,=json.loads(cmd('docker','network','inspect',cell['network_id']))
    info,=json.loads(cmd('docker','inspect',peer))
    name='fixture26-'+cell['cell_id']
    anchor=None
    for ident in doc['bindings']:
        r=dict(ident,**{k:cell[k] for k in ('synthetic','production_eligible','admission_probe',
            'commit','attempt','image','fingerprint','cold_manifest','network_id','proxy_id','proxy_ip')},
            src=str(src))
        cell['records'].append(r)
        require(name==network_name(r),'network')
        if anchor is None:anchor=attachment(r,net,info,None)
        r['cold_attachment']=anchor
        r['proxy_before']=snapshot(r,root)
        r['context']=dict(ident,active=True,window_start_utc=datetime.now(timezone.utc).isoformat())
        def context(active):
            tmp=cache/'context.new'
            with tmp.open('xb') as f:f.write(canonical(dict(r['context'],active=active)))
            tmp.replace(cache/'context')
        if ident['stage']=='dependency_resolution':
            report_guard.before(root/'report',r)
        context(True)
        try:
            proc=execute(root,r,client_command(r),name,lifetime_image=r['image'])
            proc.check_returncode()
        finally:
            context(False)
        from stage_review import check_cold_transition
        check_cold_transition(r)
        cold_target.verify_input(root)
        if ident['stage']=='dependency_resolution':
            from cold_parser import parse
            raw=report_guard.collect(root/'report',r,cold_target.identity(),ident['python_version'])
            from cold_review import check_client
            check_client(r['report'],ident['python_version'])
            r['frozen_dependencies']=parse(raw,r['proxy_ip'])
        r['proxy_after']=snapshot(r,root)
        require(r['removed'] and r['anchor_removed'] and r['state']['OOMKilled'] is False
                and quiet_parent(r['parent_delta']),'resource conflict')


def preserve(root,cell):
    evidence=cell['evidence']={}
    for group in ('audit','report'):
        for path in sorted((root/group).rglob('*')):
            s=path.lstat()
            if stat.S_ISDIR(s.st_mode):continue
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=2000000
                    and len(evidence)<64,'control evidence bounds')
            data=path.read_bytes()
            require(len(data)==s.st_size,'capture changed')
            evidence[str(path.relative_to(root))]=base64.b64encode(data).decode()


def verify_origin(cell):
    doc=cell['cold_manifest']
    bindings=doc['bindings']
    require(doc==manifest(cell['cell_id'],bindings) and
            cell['key']==[bindings[0]['target_id'],bindings[0]['python_version'],'linux/amd64']
            and cell['run_id']==bindings[0]['run_id'] and cell['image']==IMAGES[cell['key'][1]]
            and cell['fingerprint']==fingerprint and cell['attempt']=='1'
            and cell['commit']==os.environ['GITHUB_SHA']
            and cell['run_id']==os.environ['GITHUB_RUN_ID']
            and cell['attempt']==os.environ['GITHUB_RUN_ATTEMPT'],'capture origin')
    for row,identity in zip(cell['records'],bindings,strict=True):
        require(all(row[k]==v for k,v in identity.items()) and
                all(row[k]==cell[k] for k in ('commit','attempt','fingerprint','image','cold_manifest',
                    'network_id','proxy_id','proxy_ip','synthetic','production_eligible','admission_probe'))
                and network_name(row)=='fixture26-'+cell['cell_id'],'stage origin')


def review_capture(cell):
    rows=cell['records']
    clients=dict(cell,records=rows[4:6] if len(rows)==10 else rows[:2])
    verify_origin(clients)
    from cold_prefix import review
    from cold_install import review as review_install
    review(dict(cell,records=rows[:7]))
    review_install(cell)
    from scope_binding import verify_cell_host
    verify_cell_host(cell)
    reviews=cell['reviews']=[]
    for row in cell['records']:
        from stage_review import check_cold_transition
        check_cold_transition(row)
        result=review_resources(row,cell['cleanup'])
        reviews.append(result)
        from host_intervals import partition
        result['host_seconds']=partition(row)
        result['parent_recovery']=row['parent_watch']['recovery_state']
    assess(clients)
    receipt,_=cold_cache.offline_material(clients)
    from offline_probe import review as check_probe
    from host_intervals import review_sequence
    check_probe(dict(cell,records=rows[4:7]))
    review_sequence([dict(r,host_seconds=d['host_seconds']) for r,d in zip(cell['records'],reviews,strict=True)])
    cell.update(review=clients['review'],cache_review=clients['cache_review'])
    require(canonical(cell['offline_handoff'])==canonical(receipt),'offline receipt drift')
    cell.update(capture_complete=True,measurement_validity='INCONCLUSIVE')


def verify_handoff(records,raw,version):
    first,last=records
    require(first['stage']=='dependency_resolution' and last['stage']=='dependency_acquisition'
            and not any(k.startswith('report') for k in last),'cold report placement')
    require(digest(raw)==first['report_sha256'] and
            base64.b64decode(first['report_b64'],validate=True)==raw,'cold report changed')
    parsed=report_guard.decode(raw,cold_target.identity(),version)
    require(canonical(parsed)==canonical(first['report']),'cold report parser drift')


def assess(cell):
    def read(name):return base64.b64decode(cell['evidence'][name],validate=True)
    rows=[]
    for r in cell['records']:
        events=[json.loads(line,object_pairs_hook=unique) for line in
                read('audit/executions/'+r['execution_id']+'.jsonl').splitlines()]
        rows.append(dict(events=events,context=r['context'],execution_id=r['execution_id'],
                         state=r['state'],proxy_during=dict(target=r['proxy_during']['client'])))
    require(len(rows)==2,'stage count')
    review(read('audit/request_windows.jsonl'),rows)
    require(read('report/downloads/'+NAME)==build(),'target')
    url,size,pin=pinned(False)
    wheel=read('report/downloads/'+url.split('/')[-1])
    require(len(wheel)==size and digest(wheel)==pin,'dependency')
    from cold_review import check_objects,verify_report
    bindings=cell['cold_manifest']['bindings']
    expected,windows,audits,objects=check_objects(rows,bindings,read)
    expected.update('audit/executions/'+b['execution_id']+'.jsonl' for b in bindings)
    expected.update(('audit/request_windows.jsonl','report/pip_report.json',
                     'report/downloads/'+NAME,'report/downloads/'+url.split('/')[-1]))
    require(set(cell['evidence'])==expected,'control evidence inventory')
    raw=read('report/pip_report.json')
    verify_handoff(cell['records'],raw,cell['key'][1])
    cell['review']=verify_report(raw,cell['proxy_ip'],cell['key'][1],windows,audits)
    require(cell['review']['selected']==cell['records'][0]['frozen_dependencies'],
            'resolution manifest drift')
    cell['cache_review']=cold_cache.review(cell['cache_payloads'],cell['cache_sidecars'],objects)


def teardown(cell,root):
    peer=cell['proxy_id']
    try:
        cell['proxy_logs']=cmd('docker','logs',peer)
    finally:
        cmd('docker','rm','-f',peer)
        require(not cmd('docker','ps','-aq','--no-trunc','--filter','id='+peer),'proxy removal')
        cell['proxy_removed']=True
        cell['proxy_removed_at']=time.monotonic()
        for r in cell['records']:
            if 'proxy_id' in r:r['proxy_removed']=True
        preserve(root,cell)
        if 'cache_sidecars' in cell:
            cell['cache_payloads']=cold_cache.after_stop(root/'proxy',cell['cache_identity'])


def run(src,out,version):
    cell=plan(version)
    name='fixture26-'+cell['cell_id']
    with isolated(cell,name,out/(version+'.json'),review_capture) as root:
        cache=root/'proxy'
        audit=root/'audit'
        cmd('sudo','install','-d','-m','755','-o',str(os.getuid()),cache,root/'inputs',root/'offline')
        cold_target.prepare_input(root)
        import cold_prefix
        cold_prefix.run(cell,root)
        cmd('sudo','install','-d','-m','755','-o','65534','-g','65534',cache/'files',cache/'simple',audit)
        (cache/'control.json').write_bytes(canonical(cell['cold_manifest']))
        require(not list((cache/'files').iterdir()) and not list((cache/'simple').iterdir()),'cold start')
        peer=cell['proxy_id']=cmd('docker','create','--network=bridge','--user=65534:65534',
            '--read-only','--ipc=none','--cap-drop=ALL','--security-opt=no-new-privileges',
            '--pids-limit=32','--memory=256m','--memory-swap=256m','--tmpfs=/dev/mqueue:ro,nosuid,nodev,noexec,size=4096',
            '-v',str(src)+':/src:ro','-v',str(cache)+':/cache:ro',
            '-v',str(cache/'files')+':/cache/files:rw','-v',str(cache/'simple')+':/cache/simple:rw',
            '-v',str(audit)+':/audit:rw',cell['image'],'python','-I','-S','-B','-c',SERVER)
        try:
            cmd('docker','start',peer)
            cmd('docker','network','connect',name,peer)
            ip=cell['proxy_ip']=json.loads(cmd('docker','inspect',peer))[0]['NetworkSettings']['Networks'][name]['IPAddress']
            (cache/'address.tmp').write_text(ip)
            (cache/'address.tmp').rename(cache/'address')
            ready(peer)
            stages(cell,root,src)
            from dependency_chain import sidecars
            cell['cache_identity']=cold_cache.inventory(cache)
            cell['cache_sidecars']=sidecars(peer,cold=True)
        finally:
            teardown(cell,root)
        # The proxy and both clients are gone. Validate before the quota volume is retired.
        clients=dict(cell,records=cell['records'][4:])
        verify_origin(clients)
        assess(clients)
        cell.update(review=clients['review'],cache_review=clients['cache_review'])
        cold_target.verify_input(root)
        cell['offline_handoff']=cold_cache.stage_offline(root/'offline',clients)
        cell['offline_sealed_at']=time.monotonic()
        from offline_probe import run as probe
        tail=dict(cell,records=cell['records'][4:])
        try:
            probe(tail,root)
        finally:
            cell['records'].extend(tail['records'][2:])
        import cold_install
        cold_install.run(cell,root)


def main(args):
    import tempfile,shutil,subprocess,sys
    from rehearsal import extract,verify
    from cold_sidecar import install
    require(args in (['--preflight'],['--synthetic-cold']),'explicit engineering mode')
    with tempfile.TemporaryDirectory() as tmp:
        release=Path(tmp)/'release'
        extract(release)
        verify(release)
        src=Path(tmp)/'src'
        shutil.copytree(release/'package/src',src)
        install(src)
        subprocess.run([sys.executable,'-ISB','-c',
            "import sys;sys.path.insert(0,sys.argv[1]);from stage2_framework.layer_b_proxy import main;from cold_sidecar import create",
            str(src)],check=True)
        verify(release)
        if args==['--preflight']:
            return
        require(os.environ.get('STAGE2_LEAF_WATCH')=='synthetic'
                and os.environ.get('GITHUB_REPOSITORY')=='chenkchenck/pypi-remediation-deployability-study'
                and os.environ.get('GITHUB_REF')=='refs/heads/stage2-terminal-evidence-rc6'
                and cmd('git','rev-parse','HEAD')==os.environ['GITHUB_SHA'],'engineering context')
        out=Path(os.environ['RUNNER_TEMP'])/'cold-probe'
        out.mkdir()
        for v,image in IMAGES.items():
            cmd('docker','pull','--platform','linux/amd64',image)
            run(src,out,v)
        from cold_receipt import verify_all
        verify_all(out,out.parent/'stage2-volumes',tuple(IMAGES))
        verify(release)


if __name__=='__main__':
    import sys
    main(sys.argv[1:])
