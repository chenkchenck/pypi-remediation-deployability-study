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
         and re.fullmatch('FINAL( [0-9]+){18}',lines[1]),'transcript')
    nums=list(map(int,lines[1].split()[1:]))
    serial,bound,pid_seen,pid,local,failed,mem_seen,pages,oom,killed,errors=nums[:11]
    off_seen,opages,off_oom,off_killed,usage,offline,free=nums[11:]
    need(all(0<=n<2**64 for n in nums) and lines[0]==f'BOUND {serial}' and
         bound==pid_seen==mem_seen==off_seen==1 and errors==0,'callback inventory')
    need(row['start']['end']<=doc['armed_ns']<row['released']<resource['delete_begin_ns']
         <=offline<=free<=doc['joined_ns'],'callback window')
    events=resource['events']
    need(pid==local==failed==events['pids.events']['max'],'PID disagreement')
    need(oom==off_oom==events['memory.events']['oom'] and
         killed==off_killed==events['memory.events']['oom_kill'] and
         row['state']['OOMKilled'] is (killed>0),'OOM disagreement')
    need(usage<=opages and resource['leaf_tail_peak_bytes']<=opages*doc['page']<=pages*doc['page']
         <=resource['retained_parent_peak_bytes'],'peak disagreement')
    return serial

def review(read,records,identity,cell,commands,receipts,pins,*,with_probe=False):
    order=tuple(ORDER) if with_probe else NINE
    need(type(with_probe) is bool and len(records)==len(order) and
         set(receipts)==set(pins)==set(order),'receipt coverage')
    need(CONFIG[identity['python_version']]==identity['image'] and identity['attempt']=='1','configuration')
    seen={k:set() for k in ('id','execution_id','serial','group')}
    prior=None
    for name,rec in zip(order,records,strict=True):
        raw=read(name+'.json')
        prior=before_next(raw,name,commands[name],rec,identity,cell,prior,read)
        row=json.loads(raw,object_pairs_hook=unique)
        resource=replay_resource(row,read)
        serial=match(row,raw,resource,receipts[name],pins[name])
        for key,value in [('id',row['id']),('execution_id',row['execution_id']),
                          ('serial',serial),('group',tuple(row['start']['group']))]:
            need(value not in seen[key],'duplicate '+key)
            seen[key].add(value)
    return dict(matched=len(order),terminal='INCONCLUSIVE',production_eligible=False,
                scope='synthetic-only')
