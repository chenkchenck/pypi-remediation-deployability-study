"""Synthetic private-volume handoff. No Docker access from either client or proxy."""
import json,re,time
from snapshot import need
from request_window import canonical
from index_evidence import digest
from onefile import pinned
from offline_plan import read,verify_inputs
from offline_snapshot import seal,verify


def daemon(cmd):
    value=cmd('info','--format','{{.ID}}').strip()
    need(re.fullmatch('[a-zA-Z0-9:-]{20,128}',value),'daemon identity')
    return value


def observe(cmd,cid,image):
    need(re.fullmatch('[0-9a-f]{64}',cid),'proxy id')
    engine=daemon(cmd)
    info,=json.loads(cmd('inspect',cid))
    state=info['State']
    need(info['Id']==cid and info['Image']==image and info['RestartCount']==0
         and state['Running'] is True and not state['Paused'] and not state['Restarting']
         and state['Status']=='running' and state.get('Dead') is state.get('OOMKilled') is False
         and state.get('Error')=='' and type(state['Pid']) is int and state['Pid']>1 and state['StartedAt'] and daemon(cmd)==engine,'proxy identity')
    return dict(daemon=engine,id=cid,image=image,pid=state['Pid'],started=state['StartedAt'],
                at=time.monotonic_ns())


def absent(cmd,peer):
    need(daemon(cmd)==peer['daemon'],'wrong daemon')
    ids=cmd('ps','-aq','--no-trunc').splitlines()
    need(all(re.fullmatch('[a-f0-9]{64}',i) for i in ids) and peer['id'] not in ids
         and daemon(cmd)==peer['daemon'],'proxy residual')


def snapshot(root,volume,review):
    from cold_outputs import verify as verify_outputs
    from cold_target import NAME,build
    need(review['schedule']==volume['cold_schedule_sha256'] and
         review['outputs']==digest(canonical(volume['cold_outputs'])) and
         review['production_eligible'] is False,'unbound review')
    snap=verify_outputs(root,volume)
    url,size,pin=pinned(False)
    name=url.rsplit('/',1)[1]
    selected,=review['selection']
    cache=review['cache']['files/'+name]
    need(selected['filename']==name and selected['sha256']==cache['sha256']==pin
         and cache['source']==url and cache['bytes']==size,'cache selection')
    folder=root/'offline_cache'
    st=folder.lstat()
    need([st.st_dev,st.st_ino]==volume['directories']['offline_cache']
         and st.st_dev==root.stat().st_dev,'offline directory changed')
    need(volume['inputs']=={'cache/'+NAME:digest(build())},'initial input inventory')
    verify_inputs(root,volume['inputs'])
    raw=read(root/'report/downloads'/name)
    need(len(raw)==size and digest(raw)==pin,'wheel drift')
    sizes=seal(folder,{name:pin},{name:raw})
    need(verify_outputs(root,volume)==snap,'output drift')
    inputs={**volume['inputs'],'offline_cache/'+name:pin}
    verify_inputs(root,inputs)
    volume['inputs']=inputs
    return dict(files={name:pin},sizes=sizes,outputs=review['outputs'],review=digest(canonical(review)),at=time.monotonic_ns())


class Handoff:
    def __init__(self,root,volume,private,upstream,peers):
        self.root,self.volume=root,volume
        self.commands=(private,upstream)
        self.peers=tuple(dict(p) for p in peers)
        need(len(self.peers)==2 and len({p['id'] for p in peers})==2
             and len({p['daemon'] for p in peers})==2,'separate proxies')
        self.pin=None
        self.failed=False

    def stopped(self):
        for cmd,peer in zip(self.commands,self.peers,strict=True):
            absent(cmd,peer)

    def promote(self,schedule,cell,windows,observations):
        need(self.pin is None and 'seal_attempt' not in self.volume and schedule.volume is self.volume,
             'seal already attempted')
        self.volume['seal_attempt']=time.monotonic_ns()
        from proxy_lifetime import validate
        from isolated_transfer import read as transfer_read
        for peer in self.peers:
            validate(peer,schedule.retired[4][4],schedule.retired[5][2]['at'])
        need(transfer_read(windows.control,'shutdown',4096)==canonical(dict(
            manifest=digest(windows.raw),action='stop')),'missing host shutdown')
        private,upstream=self.peers
        need(private['id']==cell['proxy_id'] and windows.root==self.root and
             all(p['image']==schedule.head['image'] and p['at']<schedule.retired[4][2]['at']
                 for p in self.peers) and schedule.retired[5][2]['at']<self.volume['seal_attempt'],
             'proxy lifetime')
        self.stopped()
        import base64
        from isolated_transfer import ROUTES
        need(len(observations)==3,'proxy observations')
        for (url,_),(ctx,connection,peer,body) in zip(ROUTES,observations,strict=True):
            need(re.fullmatch('[a-f0-9]{32}',connection) and peer['url']==url,'observed route')
            prefix='audit/cold/'+connection
            tls=json.loads(base64.b64decode(cell['evidence'][prefix+'.tls'],validate=True))
            need(tls['peer']==peer and tls['context']==ctx and tls['window']['connection']==connection
                 and base64.b64decode(cell['evidence'][prefix+'.body'],validate=True)==body,'proxy evidence')
        proof=windows.finish(schedule.doc,observations)
        review=schedule.review_outputs(self.root,cell)
        result=snapshot(self.root,self.volume,review)
        self.stopped()
        need(proof==windows.finish(schedule.doc,observations),'transfer drift')
        self.volume['cold_seal']=dict(result,peers=self.peers,transfer=proof)
        self.pin=digest(canonical(self.volume['cold_seal']))
        self.check()

    def check(self):
        need(not self.failed,'quarantined handoff')
        self.failed=True
        need(self.pin and self.pin==digest(canonical(self.volume['cold_seal'])),'unsealed')
        self.stopped()
        receipt=self.volume['cold_seal']
        verify(self.root/'offline_cache',receipt['files'],receipt['sizes'])
        verify_inputs(self.root,self.volume['inputs'])
        from cold_outputs import verify as verify_outputs
        verify_outputs(self.root,self.volume)
        need(digest(canonical(self.volume['cold_outputs']))==receipt['outputs'],'output continuity')
        self.failed=False
