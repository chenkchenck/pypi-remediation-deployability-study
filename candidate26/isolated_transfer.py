"""Synthetic three-object transport. No listener, arbitrary request, or production entry."""
import json,os,re,stat,time
from contextlib import contextmanager
from email.message import Message
from io import BytesIO
from cold_control import INDEX,MEDIA,transfer_phase
from cold_review import peer_record

from onefile import pinned,checked_body,check_type,valid_media
from request_window import BOUND,canonical,require,snapshot,unique
from index_evidence import digest

ROUTES=((INDEX,MEDIA),)+tuple((pinned(m)[0],'application/octet-stream') for m in (True,False))


def once(folder,name,data,*,host_readonly=False):
    # Bind-mount the other process's directory read-only. No overwriting old receipts.
    tmp=folder/(name+'.pending')
    with tmp.open('xb') as f:
        f.write(data)
        f.flush()
        if host_readonly:os.fchmod(f.fileno(),0o444)
        os.fsync(f.fileno())
    try:os.link(tmp,folder/name)
    finally:tmp.unlink()
    fd=os.open(folder,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def read(folder,name,limit):
    fd=os.open(folder/name,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and 0<s.st_size<=limit,'transfer file')
        value=f.read(limit+1)
        end=os.fstat(fd)
        require(s.st_size==len(value)==end.st_size and s.st_mtime_ns==end.st_mtime_ns,'transfer changed')
        return value


def ticket(doc,step,ctx,connection):
    from cold_sidecar import manifest
    require(type(step) is int and 0<=step<3 and doc==manifest(doc['cell'],doc['bindings']),'scope')
    phase=transfer_phase(doc['bindings'][0]['python_version'],step)
    require(all(ctx[k]==v for k,v in doc['bindings'][phase].items()) and ctx['active'] is True
            and re.fullmatch('[a-f0-9]{32}',connection),'window')
    return canonical(dict(manifest=digest(canonical(doc)),step=step,connection=connection,
                          context=digest(canonical(ctx))))


def serve_one(requests,replies,context,doc,i,transport):
    """Only the isolated upstream proxy may supply restricted_transport here."""
    require(type(i) is int and 0<=i<3,'ordinal')

    name=str(i)
    raw=read(requests,name,4096)
    ctx=snapshot(context)
    connection=json.loads(raw,object_pairs_hook=unique)['connection']
    require(raw==ticket(doc,i,ctx[0],connection),'request binding')
    for j in range(i):
        prefix=str(j)
        claim=read(replies,prefix+'.claim',4096)
        old=json.loads(claim,object_pairs_hook=unique)
        note=json.loads(read(replies,prefix+'.done',4096),object_pairs_hook=unique)
        require(claim==read(requests,prefix,4096) and old['manifest']==digest(canonical(doc))
                and old['step']==j and note['request']==digest(claim)
                and note['body']==digest(read(replies,prefix+'.body',1000000)),'broken chain')
        peer_record(note['peer'],ROUTES[j][0])
        require(connection!=old['connection'],'duplicate connection')
    once(replies,name+'.claim',raw)
    url,media=ROUTES[i]
    peers=[]
    require(ctx==snapshot(context),'stale request')
    with transport(peers.append)(url,media,timeout=25) as response:
        peer,=peers
        peer_record(peer,url)
        if i:
            check_type(response.headers,{})
            data=checked_body(response,metadata=i==1)
        else:
            headers=response.headers.get_all
            require(response.status==200 and headers('Content-Type')==[MEDIA] and
                    not any(headers(k) for k in ('Transfer-Encoding','Location','Content-Encoding')),'index headers')
            length,=headers('Content-Length')
            require(re.fullmatch('[1-9][0-9]{0,6}',length) and int(length)<=1000000,'index length')
            data=response.read(int(length)+1)
            require(len(data)==int(length),'index length')
        kind=response.headers['Content-Type']
    require(ctx==snapshot(context) and raw==read(requests,name,4096),'window changed')
    once(replies,name+'.body',data)
    once(replies,name+'.done',canonical(dict(request=digest(raw),peer=peer,body=digest(data),media=kind)))


def client(requests,replies,doc,audit):
    @contextmanager
    def get(url,media,*,timeout):
        require((url,media) in ROUTES and type(timeout) in (int,float) and 0<timeout<=30,'route')
        i=ROUTES.index((url,media))
        name=str(i)
        w=BOUND.get()
        w.current()
        raw=ticket(doc,i,w.ctx,w.key['connection'])
        require(not any(os.path.lexists(replies/(name+suffix))
                        for suffix in ('.claim','.body','.done')),'preexisting reply')
        once(requests,name,raw)
        deadline=time.monotonic()+timeout
        while True:
            w.current()
            if time.monotonic()>=deadline:raise TimeoutError('transfer')
            try:
                note=json.loads(read(replies,name+'.done',4096),object_pairs_hook=unique)
                break
            except FileNotFoundError:time.sleep(0.01)
        data=read(replies,name+'.body',1000000)
        require(read(replies,name+'.claim',4096)==raw and note['request']==digest(raw) and note['body']==digest(data),'reply binding')
        peer_record(note['peer'],url)
        w.current()
        audit(note['peer'])
        result=BytesIO(data)
        result.status=200
        result.headers=Message()
        result.headers['Content-Type']=note['media']
        result.headers['Content-Length']=str(len(data))
        yield result
        w.current()
    return get


def install_private(src):
    """Only in a freshly verified disposable source tree with network disabled."""
    from cold_sidecar import install
    from pathlib import Path
    install(src)
    sidecar=src/'cold_sidecar.py'
    text=sidecar.read_text()
    hook='cold_control.restricted_transport(peer)'
    require(text.count(hook)==1,'upstream hook')
    for module in ('isolated_transfer','cold_review','cold_target'):
        with (src/(module+'.py')).open('xb') as f:
            f.write(Path(__file__).with_name(module+'.py').read_bytes())
    text='from isolated_transfer import client as private_client\n'+text.replace(
        hook,"private_client(Path('/transfer/out'),Path('/transfer/in'),doc,peer)")
    source="cache/'control.json'"
    require(text.count(source)==1,'control directory hook')
    text=text.replace(source,"Path('/transfer/control/control.json')")
    compile(text,'private-sidecar','exec')
    sidecar.write_text(text)
    proxy=src/'stage2_framework/layer_b_proxy.py'
    code=proxy.read_text()
    site='    from cold_sidecar import create\n'
    require(code.count(site)==1,'private context entry')
    code=code.replace(site,site+"    if str(context_file) != '/transfer/control/context': raise ValueError('private context')\n")
    compile(code,'private-proxy','exec')
    proxy.write_text(code)


# A worker starts before either client is released. The only waiting
# allowance is the observed cold cell's shared setup/control reserve.
# This is not a transport timeout and grants no new route or request.
STAGE_SECONDS=180
CONTROL_SECONDS=240
PAIR_SECONDS=CONTROL_SECONDS+2*STAGE_SECONDS


def wait_marker(path,deadline,interval,reason):
    while True:
        ready=os.path.lexists(path)
        if time.monotonic()>=deadline:raise TimeoutError(reason)
        if ready:return
        time.sleep(interval)


def serve_cell(requests,replies,control,expected_sha256,*,pair_start=None):
    """One synthetic upstream worker. Host supplies a read-only control directory and pin."""
    from cold_control import restricted_transport
    from cold_sidecar import manifest
    raw=read(control,'control.json',4096)
    require(digest(raw)==expected_sha256,'host manifest pin')
    doc=json.loads(raw,object_pairs_hook=unique)
    require(raw==canonical(manifest(doc['cell'],doc['bindings'])),'worker manifest')
    require(not any(replies.iterdir()),'nonempty response directory')
    # A restart after any interruption requires a new cell, even before the first fetch.
    once(replies,'worker',expected_sha256.encode())
    for step in range(3):
        phase=transfer_phase(doc['bindings'][0]['python_version'],step)
        deadline=(time.monotonic()+STAGE_SECONDS if pair_start is None else
                  pair_start+CONTROL_SECONDS+(phase+1)*STAGE_SECONDS)
        wait_marker(requests/str(step),deadline,.01,'missing transfer step')
        require(read(control,'control.json',4096)==raw,'control changed')
        serve_one(requests,replies,control/'context',doc,step,restricted_transport)
        if time.monotonic()>=deadline:raise TimeoutError('late transfer receipt')
    require(read(control,'control.json',4096)==raw,'control changed')
    once(replies,'complete',canonical(dict(manifest=expected_sha256,
         receipts=[digest(read(replies,str(i)+'.done',4096)) for i in range(3)])))


def check_complete(requests,replies,doc,objects):
    """After both workers stop, compare with independent private proxy observations."""
    from cold_sidecar import manifest
    require(doc==manifest(doc['cell'],doc['bindings']) and len(objects)==3,'transfer plan')
    pin=digest(canonical(doc))
    require(read(replies,'worker',64)==pin.encode(),'worker identity')
    require({f.name for f in requests.iterdir()}=={'0','1','2'} and
            {f.name for f in replies.iterdir()}=={'worker','complete'}|
            {str(i)+suffix for i in range(3) for suffix in ('.body','.claim','.done')},'inventory')
    receipts=[]
    seen=set()
    for i,(ctx,connection,peer,body) in enumerate(objects):
        name=str(i)
        raw=ticket(doc,i,ctx,connection)
        require(connection not in seen and read(requests,name,4096)==raw==
                read(replies,name+'.claim',4096),'claim binding')
        seen.add(connection)
        peer_record(peer,ROUTES[i][0])
        require(read(replies,name+'.body',1000000)==body,'private body')
        receipt=read(replies,name+'.done',4096)
        note=json.loads(receipt,object_pairs_hook=unique)
        require(valid_media([note["media"]]) if i else note["media"]==MEDIA,"receipt media")
        require(receipt==canonical(dict(request=digest(raw),peer=peer,body=digest(body),
                                        media=note['media'])),'private receipt')
        receipts.append(digest(receipt))
    final=canonical(dict(manifest=pin,receipts=receipts))
    require(read(replies,'complete',4096)==final,'completion')
    return digest(final)


def wait_shutdown(control,pin,*,pair_start=None):
    """A supervised proxy stays available until both client cgroups have closed."""
    deadline=time.monotonic()+400 if pair_start is None else pair_start+PAIR_SECONDS
    wait_marker(control/'shutdown',deadline,.05,'proxy shutdown')
    require(not os.path.lexists(control/'context') and digest(read(control,'control.json',4096))==pin
            and read(control,'shutdown',4096)==canonical(dict(manifest=pin,action='stop')),
            'proxy shutdown binding')


def supervised_upstream(requests,replies,control,pin):
    require(not os.path.lexists(control/'shutdown'),'stale shutdown')
    start=time.monotonic()
    serve_cell(requests,replies,control,pin,pair_start=start)
    wait_shutdown(control,pin,pair_start=start)


def supervised_private(control,pin):
    """For the private synthetic bridge only. Run in the verified private overlay."""
    from pathlib import Path
    from stage2_framework.layer_b_proxy import start_layer_b_proxy
    require(control==Path('/transfer/control') and digest(read(control,'control.json',4096))==pin
            and not os.path.lexists(control/'shutdown'),'private control')
    start=time.monotonic()
    server,thread,port=start_layer_b_proxy(Path('/cache'),Path('/audit/log'),
        host='172.30.0.2',port=18080,context_file=control/'context')
    try:
        require(port==18080 and thread.is_alive(),'private startup')
        print('ready',flush=True)
        wait_shutdown(control,pin,pair_start=start)
        require(thread.is_alive(),'proxy stopped early')
    finally:
        if thread.is_alive():server.shutdown()
        server.server_close()
        thread.join(5)
        require(not thread.is_alive(),'proxy residual')
