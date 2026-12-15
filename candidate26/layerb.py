"""Frozen allowlist proxy, isolated synthetic cache, no uplink."""
import base64,hashlib,json,os,tempfile,time,uuid,sys
from pathlib import Path
from rehearsal import prepare,IMAGES,check
from cell26 import execute,scratch,fingerprint,base
from runtime26 import cmd,space
import proxy_contract
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(temp,wheel,v,image,out,index):
    from stage2_framework.proxy_audit import execution_audit_log_path
    uid=uuid.uuid4().hex
    network='fixture26-'+uid
    ctx=dict(execution_id=uid,stage='dependency_acquisition',run_id=os.environ['GITHUB_RUN_ID'],
             target_id='synthetic-'+uid,python_version=v)
    r=dict(**ctx,commit=os.environ['GITHUB_SHA'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
           image=image,synthetic=True,fingerprint=fingerprint,index=index,expected=sha(wheel.read_bytes()))
    name=wheel.name
    proxy=None
    r.update(isolated_tls_fixture=True,admission_probe=True,production_eligible=False,
             fixture_b64=base64.b64encode(wheel.read_bytes()).decode('ascii'))
    r['network_id']=cmd('docker','network','create','--internal',network)
    try:
        with scratch(r) as root:
            cache=root/'proxy'
            cmd('sudo','install','-d','-m','755','-o',str(os.getuid()),cache)
            audit=root/'audit'
            cmd('sudo','install','-d','-m','755','-o','65534','-g','65534',audit)
            cmd('sudo','install','-d','-m','755','-o','65534','-g','65534',cache/'simple',cache/'files')
            origin=cache/'fixture'
            origin.mkdir()
            (origin/name).write_bytes(wheel.read_bytes())
            cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=files.pythonhosted.org',
                '-addext','subjectAltName=DNS:files.pythonhosted.org','-keyout',origin/'key','-out',origin/'cert')
            (origin/'key').chmod(0o644)
            (cache/'context').write_text(json.dumps(dict(ctx,active=True)))
            try:
                proxy=cmd('docker','run','-d','--network='+network,'--user=65534:65534','--read-only','--ipc=none',
                    '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=32','--memory=256m',
                    '-v',str(temp/'release/package/src')+':/src:ro','-v',str(cache)+':/cache:ro',
                    '--add-host=files.pythonhosted.org:127.0.0.1','--env=SSL_CERT_FILE=/origin/cert',
                    '-v',str(origin)+':/origin:ro','-v',str(base/'origin.py')+':/origin.py:ro',
                    '-v',str(cache/'files')+':/cache/files:rw','-v',str(cache/'simple')+':/cache/simple:rw',
                    '-v',str(audit)+':/audit:rw','-w','/src',image,'python','-B','/origin.py',
                    '--cache-dir','/cache','--audit-log','/audit/log','--context-file','/cache/context')
                ip=next(iter(json.loads(cmd('docker','inspect',proxy))[0]['NetworkSettings']['Networks'].values()))['IPAddress']
                r.update(proxy_id=proxy,proxy_ip=ip)
                proxy_contract.ready(proxy)
                r['proxy_before']=proxy_contract.inspect(r,root)
                check(not list((cache/'files').iterdir()) and not list((cache/'simple').iterdir()),'cold cache')
                script="""import http.client,sys,time,hashlib,pathlib,subprocess,json,os
host,name,expected=sys.argv[1:]
assert os.getuid()==65534 and os.statvfs('/').f_flag & os.ST_RDONLY
print(json.dumps(pathlib.Path('/proc/self/mountinfo').read_text().splitlines()),flush=True)
c=http.client.HTTPConnection(host,18080,timeout=5)
c.request('GET','/synthetic-denied')
assert c.getresponse().status==403
url='http://'+host+':18080/files.pythonhosted.org/'+name
subprocess.run([sys.executable,'-m','pip','download','--disable-pip-version-check','--no-index','--no-deps','--no-cache-dir','-d','/tmp/deps',url],check=True)
for path,status in [('/files.pythonhosted.org/'+name,200),('/files.pythonhosted.org/unavailable',503)]:
    c=http.client.HTTPConnection(host,18080,timeout=5)
    c.request('GET',path)
    response=c.getresponse()
    assert response.status==status
    body=response.read()
    if status==200:assert hashlib.sha256(body).hexdigest()==expected
assert hashlib.sha256(pathlib.Path('/tmp/deps',name).read_bytes()).hexdigest()==expected
"""
                proc=execute(root,r,[image,'python','-B','-c',script,ip,name,r['expected']],network,lifetime_image=image)
                r['proxy_after']=proxy_contract.inspect(r,root)
                if proc.returncode:print(proc.stderr,flush=True)
                proc.check_returncode()
                events=r['events']=[json.loads(line) for line in execution_audit_log_path(audit,uid).read_text().splitlines()]
                check([e['action'] for e in events]==['network_denied','fetched_and_cached','cache_hit','upstream_http_error'],'proxy sequence')
                check(all(all(e[k]==val for k,val in ctx.items()) for e in events) and events[1]['sha256']==r['expected'],'binding')
                check(not (audit/'unassociated_events.jsonl').exists(),'unassociated')
                check(events[3]['status']==503 and sha((cache/'files'/name).read_bytes())==r['expected'],'upstream')
                r['cache_b64']=base64.b64encode((cache/'files'/name).read_bytes()).decode('ascii')
                r['sidecar_b64']=proxy_contract.sidecar(proxy)
                r['sidecar']=json.loads(base64.b64decode(r['sidecar_b64'],validate=True))
                check(r['sidecar']==dict(sha256=r['expected'],source_urls=['https://files.pythonhosted.org/'+name]),'cache provenance')
                r['event_log_b64']=base64.b64encode(execution_audit_log_path(audit,uid).read_bytes()).decode('ascii')
                r['proxy_bytes']=sum(p.stat().st_size for p in cache.rglob('*') if p.is_file())
                r['host_end']=space(temp)
            finally:
                if proxy:
                    try:
                        path=execution_audit_log_path(audit,uid)
                        if path.exists():
                            r['event_log_b64']=base64.b64encode(path.read_bytes()).decode('ascii')
                        if (audit/'unassociated_events.jsonl').exists():
                            r['unassociated_b64']=base64.b64encode((audit/'unassociated_events.jsonl').read_bytes()).decode('ascii')
                        r['proxy_logs']=cmd('docker','logs',proxy)
                    finally:
                        cmd('docker','rm','-f',proxy)
                        check(not cmd('docker','ps','-aq','--no-trunc','--filter','id='+proxy),'proxy residual')
                        r['proxy_removed']=True
    finally:
        try:
            cmd('docker','network','rm',r['network_id'])
            check(not cmd('docker','network','ls','-q','--filter','id='+r['network_id']),'network residual')
            r['network_removed']=True
        finally:
            with (out/(uid+'.json')).open('x') as f:json.dump(r,f)
    print(v,index,'PASS',flush=True)
if __name__=='__main__':
    out=Path(os.environ['RUNNER_TEMP'])/'layerb'
    out.mkdir()
    with tempfile.TemporaryDirectory() as d:
        t=Path(d)
        wheel=prepare(t)
        for v,image in IMAGES.items():
            if os.environ['VERSION'] not in ('all',v):continue
            cmd('docker','pull','--platform','linux/amd64',image)
            run(t,wheel,v,image,out,0)
