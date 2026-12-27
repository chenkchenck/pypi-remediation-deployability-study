"""Coverage of an accepted connection in the isolated, single-request HTTP fixture."""
import contextvars
import hashlib
import json
import os
import re
import stat
import threading
import uuid
from datetime import datetime,timezone
from pathlib import Path

FIELDS=('stage','target_id','run_id','python_version','execution_id')
BOUND=contextvars.ContextVar('request_window')
LOCK=threading.Lock()
BASE='ec87d1c65e2d094aceadd098c0ac95fb510c109092c699d80bea5f1faf217211'


def require(ok,message):
    if not ok:
        raise ValueError(message)


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def unique(items):
    result=dict(items)
    require(len(items)==len(result),'duplicate context field')
    return result


def snapshot(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=4096,'context type')
        data=f.read(4097)
        require(st.st_size==len(data) and st.st_ctime_ns==os.fstat(fd).st_ctime_ns,'context changed')
    ctx=json.loads(data,object_pairs_hook=unique)
    require(set(ctx)==set(FIELDS)|{'active','window_start_utc'} and ctx['active'] is True
            and ctx['stage'] in ('dependency_resolution','dependency_acquisition')
            and all(type(ctx[k]) is str and ctx[k].strip() for k in (*FIELDS,'window_start_utc'))
            and re.fullmatch('[0-9a-f]{32}',ctx['execution_id']),'active context')
    return ctx,(st.st_dev,st.st_ino,st.st_ctime_ns,hashlib.sha256(data).hexdigest())


def append(path,record):
    data=canonical(dict(record,utc=datetime.now(timezone.utc).isoformat()))+b'\n'
    with LOCK:
        fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o644)
        try:
            info=os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'journal type')
            require(os.write(fd,data)==len(data),'journal write')
            os.fsync(fd)
        finally:
            os.close(fd)


class Window:
    def __init__(self,path,journal,source):
        self.path,self.journal=path,journal
        self.event=None
        self.key=dict(connection=uuid.uuid4().hex,client=source)
        try:
            self.ctx,self.identity=snapshot(path)
            self.key.update(context_sha256=hashlib.sha256(canonical(self.ctx)).hexdigest(),
                            execution_id=self.ctx['execution_id'])
            self.mark('open')
        except Exception:
            self.mark('invalid')
            raise

    def mark(self,status):
        append(self.journal,dict(self.key,phase=status,event_id=self.event))

    def current(self):
        require(snapshot(self.path)==(self.ctx,self.identity),'context drift')

    def associate(self,event):
        self.current()
        require(self.event is None and 'event_id' not in event,'duplicate event')
        self.event=event['event_id']=uuid.uuid4().hex
        event['connection']=self.key['connection']
        return {k:self.ctx[k] for k in FIELDS}


def guarded(base,path,journal):
    class Server(base):
        def get_request(self):
            sock,address=super().get_request()
            try:
                return sock,(address,Window(path,journal,address[0]))
            except Exception:
                sock.close()
                raise OSError('window admission denied') from None

        def process_request_thread(self,sock,bound):
            address,window=bound
            token=BOUND.set(window)
            try:
                super().process_request_thread(sock,address)
            finally:
                BOUND.reset(token)

        def finish_request(self,sock,address):
            w=BOUND.get()
            try:
                w.current()
                super().finish_request(sock,address)
                w.current()
                require(w.event is not None,'unlogged request')
                w.mark('close')
            except Exception:
                w.mark('invalid')
                raise
    return Server


def install(src):
    proxy=src/'stage2_framework/layer_b_proxy.py'
    raw=proxy.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==BASE,'frozen proxy')
    text=raw.decode()
    for old,new in [('host_ctx = _read_host_context(context_file)',
                     'from request_window import BOUND\n        host_ctx = BOUND.get().associate(event)'),
                    ('server = _ThreadedHTTPServer((host, port), handler)',
                     "from request_window import guarded\n    server = guarded(_ThreadedHTTPServer,context_file,audit_log_path.parent/'request_windows.jsonl')((host, port),handler)")]:
        require(text.count(old)==1,'proxy implementation')
        text=text.replace(old,new)
    with (src/'request_window.py').open('xb') as f:
        f.write(Path(__file__).read_bytes())
    proxy.write_text(text)
    return hashlib.sha256(proxy.read_bytes()).hexdigest()


def review(raw,rows):
    records=[json.loads(line,object_pairs_hook=unique) for line in raw.splitlines()]
    require(raw.endswith(b'\n') and all(line==canonical(r) for line,r in zip(raw.splitlines(),records)),'journal encoding')
    windows={}
    for r in records:
        phase=r['phase']
        require(phase in ('open','close') and set(r)=={'phase','utc','connection','context_sha256',
                'execution_id','client','event_id'},'journal fields')
        group=windows.setdefault(r['connection'],[])
        require(len(group)<2 and phase==('close' if group else 'open'),'journal sequence')
        group.append(r)
    seen=set()
    for row in rows:
        for event in row['events']:
            cid=event['connection']
            require(cid in windows and cid not in seen and re.fullmatch('[a-f0-9]{32}',cid),'connection binding')
            seen.add(cid)
            require(len(windows[cid])==2,'incomplete request window')
            first,last=windows[cid]
            require(first['event_id'] is None and last['event_id']==event['event_id'],'event binding')
            for x in (first,last):
                require(x['client']==row['proxy_during']['target']['address'] and
                        x['execution_id']==row['execution_id'] and
                        x['context_sha256']==hashlib.sha256(canonical(row['context'])).hexdigest(),'request binding')
            times=[datetime.fromisoformat(t.replace('Z','+00:00')) for t in
                   (row['state']['StartedAt'],first['utc'],event['utc'],last['utc'],row['state']['FinishedAt'])]
            require(times==sorted(times),'request chronology')
    require(seen and seen==set(windows),'journal coverage')
