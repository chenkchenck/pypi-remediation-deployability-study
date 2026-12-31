"""Offline synthetic join. Expected pins must come from a separate trusted host.
No receipts are generated here. A match is not production authorization.
"""
import json,re
from hashlib import sha256
from request_window import unique
from receipt_diagnostics import before_next,canonical,replay_resource
from snapshot import need
from cold_schedule import ORDER,CONFIG

NINE=tuple(s for s in ORDER if s!='offline_byte_probe')
KEYS=('commit','run_id','attempt','resource_sha256','python_version','image','joined_cell',
      'target_id','execution_id','stage','id')

def context(row,raw):
    return dict(**{k:row[k] for k in KEYS},group=row['start']['group'],stage_sha256=sha256(raw).hexdigest())

def match(row,raw,resource,receipt,pin):
    need(type(receipt) is bytes and 0<len(receipt)<=8192 and sha256(receipt).hexdigest()==pin,'independent pin')
    doc=json.loads(receipt,object_pairs_hook=unique)
    need(set(doc)=={'context','armed_ns','joined_ns','reader','reader_exit','page','scope'}
         and doc['scope']=='synthetic-only' and canonical(doc['context'])==canonical(context(row,raw)),
         'stage identity')
    need(all(type(doc[k]) is int for k in ('reader_exit','armed_ns','joined_ns','page')) and
         doc['reader_exit']==0 and doc['page']==4096,'reader state')
    lines=doc['reader'].splitlines()
    need(len(lines)==2 and re.fullmatch('BOUND [1-9][0-9]*',lines[0])
         and re.fullmatch('FINAL( [0-9]+){25}',lines[1]),'transcript')
    nums=list(map(int,lines[1].split()[1:]))
    serial,bound,pid_seen,pid,local,failed,mem_seen,pages,oom,killed,errors=nums[:11]
    off_seen,opages,off_oom,off_killed,usage,offline,free=nums[11:18]
    need(all(0<=n<2**64 for n in nums) and lines[0]==f'BOUND {serial}' and
         bound==pid_seen==mem_seen==off_seen==1 and errors==0,'callback inventory')
    need(row['start']['end']<=doc['armed_ns']<row['released']<resource['delete_begin_ns']
         <=offline<=free<=doc['joined_ns'],'callback window')
    pid_ns,inode,low,high,maximum,group_kill,sock=nums[18:]
    need(resource['delete_begin_ns']<=pid_ns<=doc['joined_ns'],'PID release window')
    need(inode==row['start']['group'][1] and inode>0,'kernel leaf identity')
    events=resource['events']
    need(pid==local==failed==events['pids.events']['max'],'PID disagreement')
    need(oom==off_oom==events['memory.events']['oom'] and
         killed==off_killed==events['memory.events']['oom_kill'] and
         row['state']['OOMKilled'] is (killed>0),'OOM disagreement')
    final=dict(low=low,high=high,max=maximum,oom=oom,oom_kill=killed,
               oom_group_kill=group_kill,sock_throttled=sock)
    need(canonical(final)==canonical(events['memory.events']),'released memory events')
    need(usage<=opages and resource['leaf_tail_peak_bytes']<=opages*doc['page']<=pages*doc['page']
         <=resource['retained_parent_peak_bytes'],'peak disagreement')
    return serial

def review(read,records,identity,cell,commands,receipts,pins,*,with_probe=False,deadline=False,pressure=False):
    order=tuple(ORDER) if with_probe else NINE
    need(type(deadline) is bool and not (deadline and with_probe),'control selection')
    need(type(pressure) is bool and not (pressure and (with_probe or deadline)),'pressure selection')
    controls={}
    if pressure:
        import pressure as stress
        controls=stress.programs()
        order=order+stress.NAMES
    if deadline:
        from deadline import NAME
        order=order+(NAME,)
    need(type(with_probe) is bool and len(records)==len(order) and
         set(receipts)==set(pins)==set(order),'receipt coverage')
    need(CONFIG[identity['python_version']]==identity['image'] and identity['attempt']=='1','configuration')
    seen={k:set() for k in ('id','execution_id','serial','group')}
    prior=None
    for name,rec in zip(order,records,strict=True):
        raw=read(name+'.json')
        row=json.loads(raw,object_pairs_hook=unique)
        if (deadline and name==NAME) or name in controls:
            if deadline:
                from deadline import verify,CONTROL
            else:
                verify,CONTROL=stress.verify,controls[name]
            from admission26 import BOOT
            from runtime26 import fingerprint
            verify(row)
            path=['/usr/local/bin/python','-I','-S','-B','-c']
            need(row['command']==path+[BOOT]+path+[CONTROL] and row['host']['NetworkMode']=='none','control command')
            need(row['resource_sha256']==fingerprint and row['stage']==rec['stage']==name and
                 row['id']==rec['container'] and row['execution_id']==rec['execution_id']
                 and row['joined_cell']==cell and row['target_id']=='synthetic-'+cell and
                 all(row[k]==v for k,v in identity.items()) and
                 row['removed'] is rec['removed'] is row['group_removed'] is True,'control identity')
            start=row['outer_before']
            need(prior['at']<start['at'] and prior['parent']==start['parent']==row['closed']['parent']
                 and canonical(prior['counts'])==canonical(start['counts'])
                 and canonical(row['outer_after'])==canonical(row['closed']['counts'])
                 and (not deadline or canonical(start['counts'])==canonical(row['closed']['counts']))
                 and row['closed']['at']>row['empty_after']['end'],'control closure')
            prior=row['closed']
        else:
            prior=before_next(raw,name,commands[name],rec,identity,cell,prior,read)
        resource=replay_resource(row,read)
        need(resource['window']['cpu_consistent'] is True,'unresolved terminal CPU accounting')
        serial=match(row,raw,resource,receipts[name],pins[name])
        for key,value in [('id',row['id']),('execution_id',row['execution_id']),
                          ('serial',serial),('group',tuple(row['start']['group']))]:
            need(value not in seen[key],'duplicate '+key)
            seen[key].add(value)
    return dict(matched=len(order),terminal='INCONCLUSIVE',production_eligible=False,
                scope='synthetic-only')
