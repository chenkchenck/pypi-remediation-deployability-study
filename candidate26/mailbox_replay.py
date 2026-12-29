"""Disconnected synthetic fixture, only upstream receives the raw bytes."""
import sys,json,time
from pathlib import Path
from urllib.request import Request
from contextlib import contextmanager
import isolated_transfer as t
import cold_control as cold
from request_window import BOUND,Window,require

root=Path('/transfer')
control=root/'control'
doc=json.loads((control/'control.json').read_bytes())
role,pin,*versions=sys.argv[1:]
if versions:
    require(versions==[".".join(map(str,sys.version_info[:3]))],"interpreter version")
require(t.digest(t.canonical(doc))==pin,'manifest')
incoming,out=root/'in',root/'out'
if role=='upstream':
    def fixture(audit):
        @contextmanager
        def get(url,media,*,timeout):
            path=Path('/fixture')/str(t.ROUTES.index((url,media)))
            body=path.read_bytes()
            audit(json.loads(path.with_suffix('.json').read_bytes()))
            s=t.BytesIO(body)
            s.headers=t.Message()
            s.headers['Content-Type']=media
            s.headers['Content-Length']=str(len(body))
            s.status=200
            yield s
        return get
    cold.restricted_transport=fixture
    if Path('/app/pip_mailbox.py').exists():
        t.supervised_upstream(incoming,out,control,pin)
    else:
        t.serve_cell(incoming,out,control,pin)
elif role=='private' and Path('/app/pip_mailbox.py').exists():
    require(not Path('/fixture').exists(),'fixture exposure')
    from pip_mailbox import proxy
    proxy(doc,control)
elif role=='private' and Path('/app/mailbox_http.py').is_file():
    require(not Path('/fixture').exists(),'fixture exposure')
    from mailbox_http import run
    run(doc,control)
else:
    require(role=='private' and not Path('/fixture').exists(),'fixture exposure')
    peers=[]
    client=cold.WindowControl(doc['bindings'],t.client(out,incoming,doc,peers.append),
                              lambda identity,url,data:t.digest(data),1000000)
    for phase,identity in enumerate(doc['bindings']):
        path=control/'context'
        deadline=time.monotonic()+15
        while True:
            require(time.monotonic()<deadline,'phase timeout')
            try:ctx=t.snapshot(path)[0]
            except FileNotFoundError:ctx={}
            if ctx.get('execution_id')==identity['execution_id']:break
            time.sleep(.02)
        for i,(url,media) in enumerate(t.ROUTES):
            if cold.transfer_phase(identity['python_version'],i)!=phase:continue
            w=Window(path,Path('/journal/log'),'127.0.0.1')
            token=BOUND.set(w)
            try:
                with client.open(Request(url),10) as response:
                    print(json.dumps([w.ctx,w.key['connection'],peers[-1],t.digest(response.read())]),flush=True)
            finally:BOUND.reset(token)
        print('closed-'+str(phase),flush=True)
