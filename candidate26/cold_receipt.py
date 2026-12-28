"""Replay the synthetic cold job's host receipts. Never issue a grant."""
import hashlib
import json
import math
import os
import re
import stat
from network_cell import OWNER
from request_window import canonical, unique, require


def load(path):
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'receipt file')
    raw=path.read_bytes()
    return json.loads(raw,object_pairs_hook=unique),hashlib.sha256(raw).hexdigest()


def verify_one(path,journal,version):
    cell,raw=load(path)
    guard=cell['volume_guard']
    key=guard['binding']['id']
    require(re.fullmatch('[0-9a-f]{32}',key) and cell['key'][1]==version
            and path.name==version+'.json','receipt name')
    binding=dict(id=key,run=os.environ['GITHUB_RUN_ID'],attempt='1',
                 commit=os.environ['GITHUB_SHA'],job='internal',execution=None,cell=cell['key'])
    start,sha=load(journal/(key+'.start.json'))
    cap,_=load(journal/(key+'.capture.json'))
    end,_=load(journal/(key+'.end.json'))
    require(guard==dict(binding=binding,status='held',start_sha256=sha) and
            start==dict(binding=binding,opened=start['opened']),'claim binding')
    rows=cell['records']
    ids=[r['execution_id'] for r in rows]
    require(len(ids)==len(set(ids))==len(rows) and len(rows) in (3,7) and all(re.fullmatch('[0-9a-f]{32}',i) for i in ids)
            and cap==dict(binding=binding,start_sha256=sha,raw_sha256=raw,filename=path.name,
                          at=cap['at'],network=cell['network_id'],proxy=cell['proxy_id'],executions=ids),
            'capture receipt')
    require(end==dict(binding=binding,start_sha256=sha,decision='clean',closed=end['closed'],
                      path=cell['quarantine'],recovered=cell['host_recovered'],loop=cell['loop'])
            and all(cell[k] is True for k in ('cleanup','detached','proxy_removed','network_removed'))
            and all(r.get('removed') is True and r.get('anchor_removed') is True
                    and 'cancel_signal' not in r for r in rows),'release receipt')
    for point in (cell['network_admitted'],cell['network_retiring']):
        net=point['inspection']
        require(point['id']==net['Id']==cell['network_id'] and point['claim']==net['Labels'][OWNER]==key
                and point['name']==net['Name']=='fixture26-'+cell['cell_id']
                and net['Internal'] is True and net['Driver']=='bridge' and net['Scope']=='local'
                and net['Containers']=={},'network receipt')
    clock=[start['opened'],cell['network_requested_at'],cell['network_admitted']['at']]
    for i,r in enumerate(rows):
        if i==len(rows)-1:
            clock.extend([cell['proxy_removed_at'],cell['offline_sealed_at']])
        clock.extend([r['host_intervals']['begin'],r['host_intervals']['end']])
    clock.extend([cell['network_retiring']['at'],cell['network_removed_at'],cap['at'],end['closed']])
    require(all(type(t) in (float,int) and math.isfinite(t) and t>0 for t in clock)
            and all(a<b for a,b in zip(clock,clock[1:])),'handoff chronology')
    from cold_runner import review_capture
    saved=canonical(cell)
    review_capture(cell)
    require(canonical(cell)==saved,'recomputed review drift')
    return clock[0],clock[-1],ids+[key,cell['proxy_id'],cell['network_id']]


def verify_all(out,journal,versions):
    require(not os.path.lexists(journal/'active.json') and
            {p.name for p in out.iterdir()}=={v+'.json' for v in versions},'cold inventory')
    last=0
    seen=set()
    for v in versions:
        opened,closed,ids=verify_one(out/(v+'.json'),journal,v)
        require(opened>last and len(set(ids))==len(ids) and not seen.intersection(ids),'cold reuse')
        seen.update(ids)
        last=closed
