"""Single synthetic private cell. The host owning the daemons must supply a scoped launcher."""
import re
from contextlib import ExitStack
import trial
from cold_schedule import Schedule,ORDER
from cold_seal import daemon,absent
from cold_collect import collect
from request_window import require


class Peers:
    """Register immediately after create, before start. Cleanup uses only owned IDs."""
    def __init__(self,volume):
        require('owned_peers' not in volume,'reused peers')
        self.volume=volume
        self.log=volume['owned_peers']=[]
        self.commands=[]
        self.closed=False

    def create(self,cmd,engine,*args):
        # A timeout may leave a container even when Docker never returned its ID.
        require(not self.closed and len(self.log)<2 and 'pending_peer' not in self.volume
                and all(p['daemon']!=engine for p in self.log) and daemon(cmd)==engine,'peer admission')
        self.volume['pending_peer']=engine
        cid=cmd('create',*args)
        self.register(cmd,engine,cid)
        del self.volume['pending_peer']
        return cid

    def register(self,cmd,engine,cid):
        require(not self.closed and len(self.log)<2 and re.fullmatch('[a-f0-9]{64}',cid)
                and all(r['id']!=cid for r in self.log),'peer id')
        self.commands.append(cmd)
        self.log.append(dict(id=cid,daemon=engine,status='owned'))
        require(daemon(cmd)==engine and len(set(p['daemon'] for p in self.log))==len(self.log),
                'peer daemon')

    def remove(self,cmd,cid):
        i,=[i for i,r in enumerate(self.log) if r['id']==cid]
        row=self.log[i]
        require(cmd is self.commands[i] and row['status']=='owned','removal owner')
        row['status']='unconfirmed'
        require(daemon(cmd)==row['daemon'],'removal daemon')
        require(cmd('rm','-f',cid)==cid,'removal acknowledgement')
        absent(cmd,row)
        row['status']='removed'

    def cleanup(self):
        self.closed=True
        # A failed removal stays unconfirmed. Never retry it or skip the other daemon.
        with ExitStack() as stack:
            for cmd,row in zip(self.commands,self.log,strict=True):
                if row['status']=='owned':stack.callback(self.remove,cmd,row['id'])

    def verify(self):
        require(self.closed and len(self.log)==2 and all(r['status']=='removed' for r in self.log),
                'unconfirmed cleanup')
        for cmd,row in zip(self.commands,self.log,strict=True):absent(cmd,row)


def run(root,volume,image,child,expected,barrier,env,anchor,retained,launch):
    """No production mode. The launcher context owns network teardown and host isolation."""
    require(volume.get('synthetic') is True and volume.get('production_eligible') is False
            and 'cold_cell' not in volume and not retained,'cell scope')
    status=volume['cold_cell']=dict(status='incomplete',production_eligible=False)
    schedule=Schedule(volume,image)
    status['schedule']=schedule.pin
    trial.cold_prefix(schedule,root,child,expected,barrier,env,anchor,retained)
    owners=Peers(volume)
    try:
        with launch(schedule,owners) as link:
            try:
                require(link.schedule is schedule and link.root==root and len(owners.log)==2
                        and owners.commands[0] is trial.cmd and owners.log[0]['id']==link.proxy,
                        'launch binding')
                trial.cold_clients(link,owners.commands[1],owners.log[1]['id'],child,expected,
                    barrier,env,anchor,retained,lambda:collect(link,trial.save),owners.remove)
            finally:owners.cleanup()
        owners.verify()
        require(volume['pair_attempt']['status']=='sealed','handoff incomplete')
        trial.cold_completion(schedule,root,child,expected,barrier,env,anchor,retained)
        owners.verify()
        schedule.verify(volume,image)
        require(schedule.cursor==len(ORDER) and list(retained)==ORDER
                and volume['tail_attempt']['status']=='retired','cell incomplete')
        status.update(status='synthetic-retired',terminal='INCONCLUSIVE')
    finally:
        if not owners.closed:owners.cleanup()
