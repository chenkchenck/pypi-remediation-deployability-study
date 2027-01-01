"""One host-generated synthetic schedule. Never load executable commands from evidence."""
import os,re,uuid
from cold_sidecar import manifest,client_command
from cold_prefix import commands
from offline_plan import IMAGES,STAGES
from request_window import canonical,require
from index_evidence import digest
from runtime26 import fingerprint
from offline_probe import command as byte_check

CONFIG={'3.11': 'sha256:9d7e0f964ba1348eed5805424131844dd261277ec623f70cf9adbebcf3e08cac', '3.12': 'sha256:d497f3e5689c500c07dd6c13dee73cd21ed4da604e09ecd99059843c09ab8cd6', '3.13': 'sha256:1027b00b5e347f838a953a6788820eaa24d51a61a13570020011bb85b86ae598'}
ONLINE=['dependency_resolution','dependency_acquisition']
ORDER=STAGES[:4]+ONLINE+['offline_byte_probe']+STAGES[4:]


def binding(volume,image):
    version=os.environ['FIXTURE_PYTHON']
    cell=volume['execution_id']
    run=os.environ['GITHUB_RUN_ID']
    commit=os.environ['GITHUB_SHA']
    require(re.fullmatch('[a-f0-9]{32}',cell) and volume['volume_guard']['binding']['execution']==cell
            and volume['key']==['synthetic-private',image,'linux/amd64']
            and volume['fingerprint']==fingerprint and CONFIG[version]==image,'volume identity')
    require(re.fullmatch('[1-9][0-9]*',run) and re.fullmatch('[a-f0-9]{40}',commit)
            and os.environ['GITHUB_RUN_ATTEMPT']=='1','run identity')
    return dict(cell=cell,python_version=version,image=image,manifest=IMAGES[version],run_id=run,commit=commit,
                attempt='1',resource_sha256=fingerprint,synthetic=True,production_eligible=False)


def programs(h,ids):
    """Generate from trusted code only, including when reviewing a retired batch."""
    v=h['python_version']
    ref=h['manifest']
    require(list(ids)==ORDER and len(set(ids.values())|{h['cell']})==len(ORDER)+1 and
            all(re.fullmatch('[0-9a-f]{32}',x) for x in ids.values()),'schedule IDs')
    doc=manifest(h['cell'],[dict(execution_id=ids[name],stage=name,python_version=v,
        run_id=h['run_id'],target_id='synthetic-'+h['cell']) for name in ONLINE])
    argv=commands(v)
    for ident in doc['bindings']:
        row=dict(ident,synthetic=True,production_eligible=False,admission_probe=True,
                 attempt='1',image=ref,proxy_ip='172.30.0.2',cold_manifest=doc)
        argv[ident['stage']]=client_command(row)
    argv['offline_byte_probe']=byte_check(ref)
    argv.update(commands(v,tail=True))
    require(list(argv)==ORDER and all(a[0]==ref for a in argv.values()),'schedule')
    return doc,argv


def replay_commands(volume,identity):
    version=identity['python_version']
    h=dict(identity,cell=volume['execution_id'],manifest=IMAGES[version],
           resource_sha256=fingerprint,synthetic=True,production_eligible=False)
    require(CONFIG[version]==identity['image'] and identity['attempt']=='1' and
            volume['fingerprint']==fingerprint and volume['key']==['synthetic-private',identity['image'],'linux/amd64']
            and [r['stage'] for r in volume['records']]==ORDER,'schedule identity')
    ids={r['stage']:r['execution_id'] for r in volume['records']}
    doc,argv=programs(h,ids)
    pin=digest(canonical([h,doc,[(k,ids[k],argv[k]) for k in ORDER]]))
    require(pin==volume['cold_schedule_sha256'],'archived schedule')
    return {k:argv[k][1:] for k in ORDER}


class Schedule:
    def __init__(self,volume,image):
        require(not volume['records'] and 'cold_schedule_sha256' not in volume,'used volume')
        self.volume=volume
        self.head=h=binding(volume,image)
        self.ids={name:uuid.uuid4().hex for name in ORDER}
        require(len(set(self.ids.values())|{h['cell']})==len(ORDER)+1,'execution collision')
        self.doc,self.argv=programs(h,self.ids)
        self.pin=volume['cold_schedule_sha256']=self.sha()
        self.handoff=None
        self.cursor=0
        self.retired=[]
        self.client_receipts=[]

    def sha(self):
        return digest(canonical([self.head,self.doc,[(k,self.ids[k],self.argv[k]) for k in ORDER]]))

    def verify(self,volume,image):
        require(volume is self.volume and self.head==binding(volume,image)
                and volume['cold_schedule_sha256']==self.pin==self.sha(),'schedule drift')
        rows=volume['records']
        require(len(rows)==self.cursor==len(self.retired) and [r['container'] for r in rows]==[x[0] for x in self.retired] and all(r['stage']==stage and r['execution_id']==self.ids[stage]
                and r['removed'] is True and re.fullmatch('[0-9a-f]{64}',r['container'])
                for r,stage in zip(rows,ORDER)) and len({r['container'] for r in rows})==len(rows),'stage history')

    def take(self,volume,image,name,script):
        self.verify(volume,image)
        require(self.cursor<len(ORDER) and ORDER[self.cursor]==name and
                script==self.argv[name][1:],'stage command')
        if self.cursor>=6:
            require(self.handoff is not None,'missing sealed handoff')
            self.handoff.check()
        self.cursor+=1
        return self.ids[name]

    def retire(self,payload,read):
        """Only after trial returned, its finally block saved the row and both groups closed."""
        require(self.cursor==len(self.retired)+1,'retirement order')
        from receipt_diagnostics import before_next
        from request_window import unique
        import json
        row=json.loads(payload,object_pairs_hook=unique)
        name=ORDER[self.cursor-1]
        rec=self.volume['records'][-1]
        expected=dict(stage=name,execution_id=self.ids[name],joined_cell=self.head['cell'],
                      target_id='synthetic-'+self.head['cell'],commit=self.head['commit'],
                      run_id=self.head['run_id'],attempt='1',python_version=self.head['python_version'],
                      image=self.head['image'],resource_sha256=fingerprint)
        require(all(row[k]==v for k,v in expected.items()) and row['id']==rec['container']
                and row['removed'] is rec['removed'] is row['group_removed'] is True
                and row['anchor_final']==row['anchor_before'] and row['anchor_before']
                and all(row.get(k) for k in ('closed','inner_closed','disk_after','journal','verdict')),
                'incomplete retirement')
        require(self.sha()==self.pin==self.volume['cold_schedule_sha256']
                and self.head==binding(self.volume,self.head['image']),'schedule drift')
        if name in ONLINE:
            require(row.get('cold_output_sha256')==digest(canonical(self.volume['cold_outputs'])),'missing cold capture')
        previous=self.retired[-1][2] if self.retired else None
        closed=before_next(payload,name,self.argv[name][1:],rec,self.head,self.head['cell'],previous,read)
        if name=='offline_byte_probe':
            from offline_probe import validate
            validate(row['stdout'],self.head['python_version'])
        self.retired.append((rec['container'],digest(payload),closed,row.get('cold_output_sha256'),row['outer_before']['at']))
        if name in ONLINE:self.client_receipts.append(bytes(payload))
        return closed

    def capture_outputs(self,root,row):
        """Bind the approved private address and the reserved client before disk readback."""
        from cold_outputs import capture
        require(self.cursor in (5,6) and len(self.retired)==self.cursor-1
                and self.sha()==self.pin==self.volume['cold_schedule_sha256']
                and self.head==binding(self.volume,self.head['image']),'capture order')
        ident=self.doc['bindings'][self.cursor-5]
        require(all(row[k]==v for k,v in ident.items()) and row['proxy_ip']=='172.30.0.2'
                and row['id']==self.volume['records'][-1]['container'],'capture identity')
        capture(root,self.volume,row,row['proxy_ip'])
        row['cold_output_sha256']=digest(canonical(self.volume['cold_outputs']))

    def bind_clients(self,cell):
        """Collector cannot substitute the client, attachment, context or runtime clock."""
        import json
        from request_window import unique
        require(len(self.client_receipts)==len(cell['records'])==2,'client count')
        for payload,receipt,identity,record in zip(self.client_receipts,self.retired[4:6],
                self.doc['bindings'],cell['records'],strict=True):
            require(digest(payload)==receipt[1],'retired client bytes')
            row=json.loads(payload,object_pairs_hook=unique)
            require(row['id']==receipt[0]==row['container']==record['container']
                    and row['proxy_id']==cell['proxy_id']==record['proxy_id']
                    and row['proxy_ip']==cell['proxy_ip']==record['proxy_ip']
                    and all(row[k]==record[k]==v for k,v in identity.items()),'retired client identity')
            for key in ('state','proxy_during','context'):
                require(canonical(row[key])==canonical(record[key]),'retired client '+key)
            require(row['proxy_during']['client']['id']==row['id'] and
                    all(row['context'][k]==v for k,v in identity.items()),'client attachment')

    def review_outputs(self,root,cell):
        """Evidence reconciliation only. Never materialize an install input here."""
        from cold_outputs import reconcile
        self.bind_clients(cell)
        self.verify(self.volume,self.head['image'])
        require(self.cursor==6 and cell['cold_manifest']==self.doc and self.retired[-1][3]==digest(canonical(self.volume['cold_outputs'])),'review order')
        h=self.head
        expected=dict(commit=h['commit'],run_id=h['run_id'],attempt=h['attempt'],
                      cell_id=h['cell'],image=h['manifest'],python_version=h['python_version'],
                      fingerprint=h['resource_sha256'],proxy_ip='172.30.0.2')
        return reconcile(root,self.volume,cell,expected)

    def seal_outputs(self,root,cell,windows,observations,private,upstream,peers):
        from cold_seal import Handoff
        require(self.cursor==len(self.retired)==6 and self.handoff is None,'handoff order')
        transfer=Handoff(root,self.volume,private,upstream,peers)
        transfer.promote(self,cell,windows,observations)
        self.handoff=transfer

    def run_pair(self,windows,commands,ids,execute,collect,remove):
        """Synthetic host only. Caller owns emergency cleanup even if admission fails.
        execute must retire one full monitored stage. collect reads exited proxies
        before removal. No unverified client bytes may enter the offline cache.
        """
        from contextlib import ExitStack
        from proxy_lifetime import monitor,release,removed,validate,bind_upstream
        volume,image=self.volume,self.head['image']
        self.verify(volume,image)
        require(volume.get('prefix_attempt')==dict(schedule=self.pin,status='retired'),'prefix not retired')
        windows.verify(self.doc)
        require(self.cursor==4 and windows.index==0 and len(commands)==len(ids)==len(set(ids))==2
                and 'pair_attempt' not in volume,'pair order')
        volume['pair_attempt']=dict(schedule=self.pin,ids=list(ids),status='incomplete')
        with ExitStack() as stack:
            peers=[stack.enter_context(monitor(cmd,cid,image))
                   for cmd,cid in zip(commands,ids,strict=True)]
            require(len({p['daemon'] for p in peers})==2 and len({p['pid'] for p in peers})==2,
                    'distinct proxy processes')
            bind_upstream(volume,peers[1])
            for i,identity in enumerate(self.doc['bindings']):
                with windows.phase(self.doc,identity):
                    execute(identity['stage'],self.argv[identity['stage']][1:])
                    self.verify(volume,image)
                    require(self.cursor==5+i,'unretired client')
            release(windows,self,commands,peers)
        cell,observations=collect()
        require(cell['proxy_id']==ids[0] and cell.get('proxy_removed') is False,'premature removal claim')
        for cmd,p in zip(commands,peers,strict=True):
            remove(cmd,p['id'])
            removed(cmd,p)
            validate(p,self.retired[4][4],self.retired[5][2]['at'])
        self.seal_outputs(windows.root,dict(cell,proxy_removed=True),windows,observations,*commands,peers)
        volume['pair_attempt']['status']='sealed'
