"""Strict integrity contract for closed engineering fixtures. No network access."""
import hashlib
import json
import os
import stat
from pathlib import Path


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def unique(values):
    obj=dict(values)
    require(len(obj)==len(values),'duplicate metadata')
    return obj


def verify_payload(data,pin):
    require(type(data) is bytes and len(data)==pin['size'] and
            hashlib.sha256(data).hexdigest()==pin['sha256'],'payload mismatch')
    return data


def read_one(folder,name,limit):
    try:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=folder)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,'rb') as stream:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid()
                and not s.st_mode&0o022 and 0<s.st_size<=limit,'unsafe cache member')
        raw=stream.read(limit+1)
        require(len(raw)==s.st_size and os.fstat(fd).st_ctime_ns==s.st_ctime_ns,'short or changed cache')
        return raw


def lookup(path,url,pin):
    require(path.name==pin['filename'] and path.parent.name==pin['group'],'cache address')
    folder=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        raw=read_one(folder,path.name,pin['size'])
        side=read_one(folder,path.name+'.sha256',4096)
    finally:
        os.close(folder)
    if raw is None and side is None:
        return None
    require(raw is not None and side is not None,'partial cache')
    verify_payload(raw,pin)
    meta=json.loads(side.decode('utf-8'),object_pairs_hook=unique)
    require(meta==dict(sha256=pin['sha256'],source_urls=[url]),'source mismatch')
    return raw


def publish(path,url,pin,body):
    verify_payload(body,pin)
    require(lookup(path,url,pin) is None,'duplicate publication')
    folder=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        side=json.dumps(dict(sha256=pin['sha256'],source_urls=[url]),sort_keys=True).encode()
        for name,payload,mode in ((path.name,body,0o644),(path.name+'.sha256',side,0o600)):
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode,dir_fd=folder)
            with os.fdopen(fd,'wb') as stream:
                require(stream.write(payload)==len(payload),'cache write')
                stream.flush()
                os.fsync(fd)
        os.fsync(folder)
    finally:
        os.close(folder)
    require(lookup(path,url,pin)==body,'publication drift')


def receive(response,url,pin):
    require(response.status==200 and response.geturl()==url,'upstream identity')
    h=response.headers
    require(h.get_all('Content-Length')==[str(pin['size'])] and
            not any(h.get_all(k) for k in ('Location','Transfer-Encoding','Content-Encoding')),
            'upstream framing')
    require(h.get_all('Content-Type')==[pin['type']],'upstream representation')
    return verify_payload(response.read(pin['size']+1),pin)


def install(src):
    """Only patch a disposable proxy already bound to the closed TLS fixture."""
    from dependency_chain import sources
    proxy=src/'stage2_framework/layer_b_proxy.py'
    data=proxy.read_bytes()
    require(hashlib.sha256(data).hexdigest()=='96e91602bc4ae6b34dbfad41acd606ca42a5a68d3c43dddb59cb5339571672a1',
            'unknown proxy input')
    sizes={'0e2d2f9c48a2b9bd973458bf7dfc7ca84286917cab51b9ea80bb2125a65185ed.cache':261,
           '2ffd474447546898823c66944c77be2de38995cd7b8975c0d4e3a78a9a3da4ae.cache':264,
           'bridge-1-py3-none-any.whl':778,'fixture-1-py3-none-any.whl':719}
    pins={url:dict(group=group,filename=name,size=sizes[name],sha256=sha,
          type='application/vnd.pypi.simple.v1+json' if group=='simple' else 'application/octet-stream')
          for url,(group,name,sha) in sources().items()}
    require(len(pins)==4,'engineering scope')
    text=data.decode()
    start=text.index('            if cached_path.exists() and method == "GET":')
    end=text.index('                    log_event({"action": "cache_hit"',start)
    block='''            from cache_admission import lookup,receive,publish
            pin=PINS.get(upstream_url)
            if method!="GET" or not pin or cached_path.name!=pin["filename"]:
                log_event(dict(action="network_denied",url=upstream_url,reason="outside_fixture"))
                self.send_error(403,"Outside fixture")
                return
            try:
                with lock:
                    raw_data=lookup(cached_path,upstream_url,pin)
            except (OSError, ValueError) as exc:
                log_event(dict(action="cache_integrity_error",url=upstream_url,error=type(exc).__name__))
                self.send_error(502,"Cache evidence invalid")
                return
            if raw_data is not None:
                    sha=pin["sha256"]
'''
    text=text[:start]+block+text[end:]
    text=text.replace('body = resp.read() if method == "GET" else b""','body = receive(resp,upstream_url,pin)')
    text=text.replace('    opener = urllib.request.build_opener(_AllowlistedRedirectHandler())',
                      '    PINS = '+repr(pins)+'\n    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),_AllowlistedRedirectHandler())')
    # Refuse before urllib follows the redirect, including otherwise allowed hosts.
    pos=text.index('            parsed = urllib.parse.urlsplit(newurl)')
    stop=text.index('    PINS = ',pos)
    text=text[:pos]+'            raise urllib.error.URLError("redirect disabled")\n\n'+text[stop:]
    begin=text.index('            if method == "GET" and status == 200:')
    end=text.index('            out_body = self._rewrite_simple_links(body)',begin)
    text=text[:begin]+'''            try:
                with lock:
                    publish(cached_path,upstream_url,pin,body)
            except (ValueError,OSError) as exc:
                log_event(dict(action="cache_integrity_error",url=upstream_url,error=type(exc).__name__))
                self.send_error(502,"Cache commit failed")
                return
            log_event(dict(action="fetched_and_cached",url=upstream_url,filename=cached_path.name,
                           sha256=pin["sha256"],bytes=len(body),integrity="fresh_verified"))
'''+text[end:]
    text=text.replace('"action": "cache_hit",','"action": "cache_hit", "integrity": "hit_verified",')
    require('body = receive(resp,upstream_url,pin)' in text and 'fresh_verified' in text
            and 'hit_verified' in text and 'cached_path.read_bytes()' not in text,'proxy integration')
    compile(text,'closed-proxy','exec')
    with (src/'cache_admission.py').open('xb') as stream:
        stream.write(Path(__file__).read_bytes())
    proxy.write_text(text)
    return pins
