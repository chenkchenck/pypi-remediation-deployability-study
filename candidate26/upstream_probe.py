"""Trusted host read-only diagnostic. Only the pinned wheel bytes, no package execution."""
import http.client,tempfile,hashlib,json,uuid,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'audit25'))
from verify import extract,verify,check
url='https://files.pythonhosted.org/packages/88/ef/eb23f262cca3c0c4eb7ab1933c3b1f03d021f2c48f54763065b6f0e321be/packaging-24.2-py3-none-any.whl'
expected='09abb1bccd265c01f4a3aa3f7a7db064b36514d2cba19a2f694fe6150451a759'
def probe(dest):
    dest.mkdir()
    with tempfile.TemporaryDirectory() as td:
        temp=Path(td)
        rel=temp/'release'
        extract(rel)
        verify(rel)
        sys.path.insert(0,str(rel/'package/src'))
        from stage2_framework.layer_b_proxy import start_layer_b_proxy
        from stage2_framework.proxy_audit import execution_audit_log_path
        uid=uuid.uuid4().hex
        ctx=dict(execution_id=uid,stage='dependency_acquisition',run_id='synthetic-local-'+uid,
                 target_id='synthetic-host-only',python_version=f'{sys.version_info.major}.{sys.version_info.minor}')
        context=dest/'context.json'
        context.write_text(json.dumps(dict(ctx,active=True)))
        server,thread,port=start_layer_b_proxy(temp/'cache',dest/'log',context_file=context)
        try:
            for route,code in [('/synthetic-denied',403)]+[('/'+url[8:],200)]*2:
                c=http.client.HTTPConnection('127.0.0.1',port,timeout=40)
                try:
                    c.request('GET',route)
                    res=c.getresponse()
                    data=res.read(1024*1024)
                    print(res.status,len(data),hashlib.sha256(data).hexdigest())
                    check(res.status==code,'status')
                    if code==200:check(hashlib.sha256(data).hexdigest()==expected,'wheel')
                finally:c.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)
        ev=[json.loads(t) for t in execution_audit_log_path(dest,uid).read_text().splitlines()]
        check([x['action'] for x in ev]==['network_denied','fetched_and_cached','cache_hit'],'sequence')
        check(all(all(e[k]==v for k,v in ctx.items()) for e in ev),'context')
        check(ev[1]['sha256']==expected and not (dest/'unassociated_events.jsonl').exists(),'source')
        print('host only, no container or install')
if __name__=='__main__':probe(Path(sys.argv[1]))
