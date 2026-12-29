"""Disconnected HTTP exercise for the private synthetic proxy only."""
import json,time
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit
from stage2_framework.layer_b_proxy import start_layer_b_proxy
from isolated_transfer import ROUTES,digest,require,snapshot
from cold_control import transfer_phase

def run(doc,control):
    base=Path('/journal')
    path=control/'context'
    server,thread,port=start_layer_b_proxy(base/'cache',base/'events',context_file=path)
    log=base/'request_windows.jsonl'
    count=0
    def request(route,media,status,action):
        nonlocal count
        conn=HTTPConnection('127.0.0.1',port,timeout=10)
        try:
            conn.request('GET',route,headers={'Accept':media})
            response=conn.getresponse()
            body=response.read()
            require(response.status==status,'status '+str(response.status))
        finally:conn.close()
        count+=1
        deadline=time.monotonic()+2
        while len(log.read_text().splitlines())<2*count:
            require(time.monotonic()<deadline,'missing close')
            time.sleep(.01)
        a,b=map(json.loads,log.read_text().splitlines()[-2:])
        require(a['phase']=='open' and b['phase']=='close' and a['connection']==b['connection']
                and b['execution_id']==identity['execution_id'],'connection')
        event=json.loads((base/'executions'/(identity['execution_id']+'.jsonl')).read_text().splitlines()[-1])
        require(event['action']==action and event['connection']==b['connection'] and event['event_id']==b['event_id']
                and all(event[k]==v for k,v in identity.items()),'audit')
        print('http '+json.dumps([a,b,event,status,digest(body)]),flush=True)
        return body,event
    try:
        for phase,identity in enumerate(doc['bindings']):
            deadline=time.monotonic()+15
            while True:
                require(time.monotonic()<deadline,'window timeout')
                try:ctx=snapshot(path)[0]
                except FileNotFoundError:ctx={}
                if ctx.get('execution_id')==identity['execution_id']:break
                time.sleep(.02)
            request('http://denied.invalid/probe','*/*',403,'network_denied')
            for i,(url,media) in enumerate(ROUTES):
                if transfer_phase(identity['python_version'],i)!=phase:continue
                route=('/files.pythonhosted.org' if i else '')+urlsplit(url).path
                fresh,event=request(route,media,200,'fetched_and_cached')
                cached,hit=request(route,media,200,'cache_hit')
                key=event['connection']
                tls=json.loads((base/'cold'/(key+'.tls')).read_bytes())
                raw=(base/'cold'/(key+'.body')).read_bytes()
                expected=raw if i else raw.replace(b'https://files.pythonhosted.org/',f'http://127.0.0.1:{port}/files.pythonhosted.org/'.encode())
                require(fresh==cached==expected and event['sha256']==hit['sha256']==digest(raw)
                        and tls['context']==ctx and tls['window']['connection']==key,'cache or TLS receipt')
                print(json.dumps([ctx,key,tls['peer'],digest(raw)]),flush=True)
            print('closed-'+str(phase),flush=True)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
