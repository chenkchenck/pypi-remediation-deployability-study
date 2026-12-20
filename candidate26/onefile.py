"""Engineering fixture only. Permit one bounded TLS GET and no other upstream traffic."""
import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
from email.message import Message
from io import BytesIO
from pathlib import Path

HOST='files.pythonhosted.org'
PATH='/packages/88/ef/eb23f262cca3c0c4eb7ab1933c3b1f03d021f2c48f54763065b6f0e321be/packaging-24.2-py3-none-any.whl'
URL='https://'+HOST+PATH
SIZE=65451
SHA256='09abb1bccd265c01f4a3aa3f7a7db064b36514d2cba19a2f694fe6150451a759'


def require(condition,reason):
    if not condition:
        raise ValueError(reason)


def public_v4():
    rows=socket.getaddrinfo(HOST,443,socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP)
    require(rows,'no A records')
    addresses=[]
    for family,kind,proto,_,(addr,port) in rows:
        ip=ipaddress.IPv4Address(addr)
        require(family==socket.AF_INET and kind==socket.SOCK_STREAM and proto==socket.IPPROTO_TCP
                and port==443 and ip.is_global and not ip.is_multicast and not ip.is_reserved
                and not ip.is_loopback and not ip.is_link_local,'non-public route')
        addresses.append(str(ip))
    return sorted(set(addresses))


def checked_body(response):
    require(response.status==200 and not response.headers.get_all('Location'),'status or redirect')
    require(response.headers.get_all('Content-Length')==[str(SIZE)] and
            not response.headers.get_all('Transfer-Encoding') and
            not response.headers.get_all('Content-Encoding'),'response framing')
    data=response.read(SIZE+1)
    require(len(data)==SIZE and hashlib.sha256(data).hexdigest()==SHA256,'payload identity')
    return data


# Wire representation of the one pinned file, independent of closed fixtures.
MEDIA='application/octet-stream'

def valid_media(values):
    # Exactly one header, matching one of the two observed CDN representations.
    return values in ([MEDIA], ['binary/octet-stream'])



def check_type(headers,log):
    log['content_types']=headers.get_all('Content-Type')
    require(valid_media(log['content_types']),'unexpected representation')


def fetch(log,timeout):
    addresses=public_v4()
    ip=addresses[0]
    log.update(addresses=addresses,selected=ip)
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    require(context.check_hostname and context.verify_mode==ssl.CERT_REQUIRED,'TLS verification')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((ip,443))
        with context.wrap_socket(sock,server_hostname=HOST) as tls:
            require(tls.getpeername()==(ip,443),'peer address')
            log.update(peer=ip,tls=tls.version(),cert_sha256=hashlib.sha256(tls.getpeercert(True)).hexdigest())
            tls.sendall(('GET '+PATH+' HTTP/1.1\r\nHost: '+HOST+'\r\nUser-Agent: pypi-remediation-layerB-proxy/0.2.24\r\n'
                         'Accept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii'))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                log['status']=response.status
                check_type(response.headers,log)
                return checked_body(response)


class OnlyFile:
    def __init__(self,directory,*,bind=False):
        self.bind=bind
        self.directory=Path(directory)
        self.lock=threading.Lock()
        self.used=False

    def open(self,req,timeout):
        require(req.get_method()=='GET' and req.full_url==URL and req.data is None,'unapproved request')
        require(0<timeout<=30,'timeout')
        with self.lock:
            require(not self.used,'already attempted')
            self.used=True
        log=dict(scope='synthetic-upstream-only',url=URL,started_ns=time.time_ns(),complete=False)
        if self.bind:
            from request_window import BOUND
            window=BOUND.get()
            window.current()
            log.update(window.key)
        with (self.directory/'request.json').open('x') as output:
            try:
                data=fetch(log,timeout)
                require(len(data)==SIZE and hashlib.sha256(data).hexdigest()==SHA256,'transport digest')
                if self.bind:
                    window.current()
                log.update(complete=True,size=SIZE,sha256=SHA256)
            except Exception as exc:
                log['error']=type(exc).__name__
                raise
            finally:
                log['finished_ns']=time.time_ns()
                json.dump(log,output,sort_keys=True)
        result=BytesIO(data)
        result.status=200
        result.headers=Message()
        # The audit retains the original TLS header. Only the verified in-memory
        # object handed to cache admission uses the canonical binary MIME.
        require(valid_media(log['content_types']),'unexpected representation')
        result.headers['Content-Type']=MEDIA
        result.headers['Content-Length']=str(len(data))
        result.geturl=lambda: URL
        return result


def candidate_overlay(source):
    """Build the same cache and connection hooks as the closed proxy, then narrow to one URL."""
    import tempfile
    import request_window,cache_admission
    require(hashlib.sha256(source.encode()).hexdigest()==request_window.BASE,'unexpected proxy input')
    with tempfile.TemporaryDirectory() as d:
        src=Path(d)
        proxy=src/'stage2_framework/layer_b_proxy.py'
        proxy.parent.mkdir()
        proxy.write_text(source)
        request_window.install(src)
        closed=cache_admission.install(src)
        text=proxy.read_text()
    original='    PINS = '+repr(closed)+'\n    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),_AllowlistedRedirectHandler())'
    require(text.count(original)==1,'proxy contract')
    pins={URL:dict(group='files',filename=PATH.split('/')[-1],size=SIZE,
                   sha256=SHA256,type=MEDIA)}
    replacement='    PINS = '+repr(pins)+"\n    from onefile import OnlyFile\n    opener = OnlyFile('/audit',bind=True)"
    text=text.replace(original,replacement)
    require('urllib.request.build_opener(' not in text and all(k not in text for k in closed),
            'residual fixture')
    compile(text,'bounded-proxy','exec')
    return text
