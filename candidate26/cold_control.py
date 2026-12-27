"""Engineering control. Caller supplies isolated proxy transport, never install."""
import re
from onefile import pinned,checked_body,check_type
from index_evidence import digest,select,require,_embedded_metadata

INDEX='https://pypi.org/simple/packaging/'
MEDIA='application/vnd.pypi.simple.v1+json'


def collect(get,save,*,index_limit):
    """get returns a context-managed response. save durably records each raw body.
    No default network implementation, credentials or production authority.
    """
    plan,pin=_control_plan(get,save,index_limit)
    bodies=[]
    for entry in plan:
        url=entry['url']
        with get(url,'application/octet-stream') as response:
            check_type(response.headers,entry)
            body=checked_body(response,metadata=entry['metadata'])
        require(save(url,body)==entry['sha256'],'artifact readback')
        bodies.append(body)
    _embedded_metadata(bodies[1],plan[1]['filename'],bodies[0])
    return dict(index_sha256=pin,objects=plan,synthetic=True,production_eligible=False)


def _control_plan(get,save,index_limit):
    require(type(index_limit) is int and index_limit>0,'index limit')
    with get(INDEX,MEDIA) as response:
        header=response.headers.get_all
        require(response.status==200 and not header('Location'),'index redirect or status')
        require(header('Content-Type')==[MEDIA] and not header('Transfer-Encoding')
                and not header('Content-Encoding'),'index headers')
        lengths=header('Content-Length') or []
        require(len(lengths)==1 and re.fullmatch('[1-9][0-9]{0,18}',lengths[0])
                and int(lengths[0])<=index_limit,'index length')
        size=int(lengths[0])
        index=response.read(size+1)
        require(len(index)==size,'index truncated')
    pin=save(INDEX,index)
    require(pin==digest(index),'index readback')
    plan=[]
    for metadata in (True,False):
        url,size,sha=pinned(metadata)
        entry=select(INDEX,index,pin,url)
        require(entry['sha256']==sha and entry['artifact_sha256']==pinned(False)[2]
                and entry['size'] in (None,size),'control pin')
        plan.append(entry)
    return plan,pin


def record_control(directory, upstream, *, identity, index_limit):
    """Proxy-side engineering only. Upstream must enforce the approved TLS policy.
    A private empty directory is reserved once. No credentials or automatic retry.
    """
    import os,json
    from contextlib import contextmanager
    fields={'run_id','attempt','commit','execution_id','target_id','python_version','stage','proxy_id'}
    require(set(identity)==fields and all(type(v) is str and v for v in identity.values())
            and identity['attempt']=='1' and identity['target_id'].startswith('synthetic-')
            and identity['stage']=='dependency_acquisition'
            and re.fullmatch('[0-9a-f]{40}',identity['commit'])
            and identity['python_version'] in ('3.11','3.12','3.13'),'control identity')
    identity=dict(identity)
    directory.mkdir(mode=0o700,exist_ok=False)
    order=[(INDEX,MEDIA)]+[(pinned(m)[0],'application/octet-stream') for m in (True,False)]
    events=[]

    def write(name,data):
        path=directory/name
        with path.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        fd=os.open(directory,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
        with path.open('rb') as f:
            require(f.read(len(data)+1)==data,'control readback')
        return digest(data)

    def log(name,record):
        write(name+'.json',json.dumps(dict(identity=identity,synthetic=True,production_eligible=False,
              record=record),sort_keys=True,allow_nan=False).encode())

    @contextmanager
    def get(url,media):
        i=len(events)
        require(i<len(order) and (url,media)==order[i],'control sequence')
        record=dict(url=url,accept=media,ordinal=i)
        events.append(record)
        log(str(i)+'-request',record)
        with upstream(url,media) as response:
            record['status']=response.status
            log(str(i)+'-response',record)
            yield response

    def save(url,body):
        event=events[-1]
        require(event['url']==url and 'sha256' not in event,'transfer binding')
        name=str(event['ordinal'])+'.body'
        event.update(member=name,sha256=write(name,body),size=len(body))
        log(str(event['ordinal'])+'-saved',event)
        return event['sha256']

    try:
        result=collect(get,save,index_limit=index_limit)
        require(len(events)==3,'transfer count')
        log('recorded',dict(events=events,result=result))
        return result
    except Exception as exc:
        log('incomplete',dict(events=events,error=type(exc).__name__))
        raise


def restricted_transport(audit):
    """For an already isolated engineering proxy only. No resolver redirects."""
    import http.client,ipaddress,socket,ssl
    from contextlib import contextmanager
    from urllib.parse import urlsplit
    allowed={INDEX:MEDIA,**{pinned(m)[0]:'application/octet-stream' for m in (True,False)}}

    @contextmanager
    def request(url,media,*,timeout=30):
        require(type(timeout) in (float,int) and 0<timeout<=30,'socket timeout')
        require(url in allowed and media==allowed[url],'control route')
        endpoint=urlsplit(url)
        host=endpoint.hostname
        rows=socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP)
        require(rows,'no A records')
        addresses=set()
        for family,kind,proto,_,(ip,port) in rows:
            addr=ipaddress.IPv4Address(ip)
            require(family==socket.AF_INET and kind==socket.SOCK_STREAM and proto==socket.IPPROTO_TCP
                    and port==443 and addr.is_global and not addr.is_multicast and not addr.is_reserved
                    and not addr.is_loopback and not addr.is_link_local,'non-public route')
            addresses.add(str(addr))
        selected=min(addresses)
        ctx=ssl.create_default_context()
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        require(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED,'TLS verification')
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((selected,443))
            with ctx.wrap_socket(sock,server_hostname=host) as tls:
                require(tls.getpeername()==(selected,443),'peer address')
                audit(dict(url=url,addresses=sorted(addresses),selected=selected,tls=tls.version(),
                           cert_sha256=digest(tls.getpeercert(True))))
                wire=(f'GET {endpoint.path} HTTP/1.1\r\nHost: {host}\r\nAccept: {media}\r\n'
                      'User-Agent: pypi-remediation-layerB-proxy/0.2.24\r\n'
                      'Accept-Encoding: identity\r\nConnection: close\r\n\r\n')
                tls.sendall(wire.encode('ascii'))
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    yield response
    return request


# Frozen image reports from 51919156643. Only this synthetic dependency
# follows these pinned pip request traces, never arbitrary production targets.
CLIENTS={'3.11':('3.11.18','24.0',0),'3.12':('3.12.16','25.0.1',0),
         '3.13':('3.13.18','26.2.2',1)}


def transfer_phase(version,step):
    require(version in CLIENTS and type(step) is int and step in (0,1,2),'cold client')
    return CLIENTS[version][2] if step==2 else 0


class WindowControl:
    """Three client-initiated misses only. Never fetch a future request eagerly."""
    def __init__(self,bindings,upstream,save,index_limit):
        import threading
        from request_window import FIELDS
        self.bindings=tuple(dict(row) for row in bindings)
        require(len(self.bindings)==2 and all(set(row)==set(FIELDS) for row in self.bindings),'bindings')
        a,b=self.bindings
        require(a['stage']=='dependency_resolution' and b['stage']=='dependency_acquisition'
                and a['execution_id']!=b['execution_id'] and a['target_id'].startswith('synthetic-')
                and all(a[k]==b[k] for k in ('target_id','run_id','python_version')),'control scope')
        self.lock=threading.Lock()
        self.get,self.save,self.limit=upstream,save,index_limit
        self.step=0

    def open(self,req,timeout):
        from request_window import BOUND
        from email.message import Message
        from io import BytesIO
        with self.lock:
            i=self.step
            self.step=-1
            require(i in (0,1,2),'closed control')
            window=BOUND.get()
            window.current()
            binding=self.bindings[transfer_phase(self.bindings[0]["python_version"],i)]
            require(all(window.ctx[k]==v for k,v in binding.items()),'wrong window')
            url=(INDEX,pinned(True)[0],pinned(False)[0])[i]
            require(req.get_method()=='GET' and req.data is None and req.full_url==url and
                    0<timeout<=30,'control request')
            media=MEDIA if i==0 else 'application/octet-stream'
            def save(source,body):
                window.current()
                require(source==url,'control source')
                result=self.save(dict(binding,**{k:window.key[k] for k in
                                  ('connection','context_sha256','client')}),source,body)
                window.current()
                require(result==digest(body),'transfer readback')
                return result
            def bounded(source,accept):
                return self.get(source,accept,timeout=timeout)
            if i==0:
                data=[]
                def remember(source,body):
                    data.append(body)
                    return save(source,body)
                self.plan,_=_control_plan(bounded,remember,self.limit)
                body,=data
            else:
                entry=self.plan[i-1]
                with bounded(url,media) as response:
                    check_type(response.headers,entry)
                    body=checked_body(response,metadata=i==1)
                save(url,body)
                if i==1:
                    self.sidecar=body
                else:
                    _embedded_metadata(body,entry['filename'],self.sidecar)
            window.current()
            result=BytesIO(body)
            result.status=200
            result.headers=Message()
            result.headers['Content-Type']=media
            result.headers['Content-Length']=str(len(body))
            result.geturl=lambda: url
            self.step=i+1
            return result


def handler_overlay(source):
    """Generate an engineering handler from the hash-checked disposable proxy."""
    from onefile import candidate_overlay
    text=candidate_overlay(source)
    start=text.index('    PINS = ')
    end=text.index("\n",text.index("    opener = OnlyFile(",start))
    text=text[:start]+'''    from cold_control import ControlCache
    controls = ControlCache(control)
    opener = control
    PINS = controls.pins'''+text[end:]
    for old,new in [
        ('def _make_handler(\n','def _make_handler(\n    control,\n'),
        ('raw_data=lookup(cached_path,upstream_url,pin)',
         'raw_data=controls.lookup(cached_path,upstream_url,pin)'),
        ('body = receive(resp,upstream_url,pin)',
         'body = controls.receive(resp,upstream_url,pin)'),
        ('publish(cached_path,upstream_url,pin,body)',
         'controls.publish(cached_path,upstream_url,pin,body)')]:
        require(text.count(old)==1,'overlay contract')
        text=text.replace(old,new)
    compile(text,'control-proxy','exec')
    return text


class ControlCache:
    def __init__(self,control):
        require(type(control) is WindowControl and control.step==0,'control opener')
        self.control=control
        self.published=set()
        self.pins={INDEX:dict(group='simple',filename=digest((INDEX+'|json').encode())+'.cache',
                              type=MEDIA)}
        for metadata in (True,False):
            url,size,sha=pinned(metadata)
            self.pins[url]=dict(group='files',filename=url.split('/')[-1],size=size,
                                sha256=sha,type='application/octet-stream')

    def lookup(self,path,url,pin):
        from cache_admission import lookup
        from request_window import BOUND
        window=BOUND.get()
        window.current()
        require(self.control.step>=0 and any(all(window.ctx[k]==v for k,v in b.items())
                for b in self.control.bindings),'cache context')
        if url not in self.published:
            import os
            require(not os.path.lexists(path) and not os.path.lexists(str(path)+'.sha256'),
                    'unwitnessed cache')
            return None
        body=lookup(path,url,pin)
        require(body is not None,'lost cache')
        window.current()
        return body

    def receive(self,response,url,pin):
        from cache_admission import receive
        if url==INDEX:
            require(self.control.step==1 and 'sha256' not in pin,'index state')
            pin.update(size=len(response.getbuffer()),sha256=self.control.plan[0]['index_sha256'])
        return receive(response,url,pin)

    def publish(self,path,url,pin,body):
        from cache_admission import publish
        from request_window import BOUND
        BOUND.get().current()
        publish(path,url,pin,body)
        BOUND.get().current()
        self.published.add(url)
