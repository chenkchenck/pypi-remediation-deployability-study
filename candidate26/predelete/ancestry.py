"""Supplemental observation only. Never overrides journal.replay or authorizes a launch."""
import os,time
from lineage import live,parent_of,relation
from peer import process
from snapshot import need

def capture(cid):
    begin=time.monotonic_ns()
    pid=os.getpid()
    with live(pid) as child:
        shim_pid,_=relation(child)
        with live(shim_pid) as shim:
            manager_pid,birth=relation(shim)
            with live(manager_pid) as manager:
                first=process(manager)
                caller=parent_of(pid,cid)
                need(caller['pid']==shim_pid and caller['start']==birth and
                     relation(child)[0]==shim_pid and relation(shim)==(manager_pid,birth)
                     and first==process(manager),'lineage changed')
    return dict(begin=begin,end=time.monotonic_ns(),caller=caller,manager_pid=manager_pid,manager=first)

def correlate(trace,entry,result,expected):
    """Compare to an independently retained supervisor trace and an exact command pin."""
    need(trace['before']==trace['after'] and trace['production_eligible'] is False,'unsettled peer')
    peer=trace['before']
    origin=entry['origin']
    need(trace['begin']<entry['entered']<=origin['begin']<origin['end']<result['begin']
         <result['end']<=result['checked']<trace['end'],'outside observation')
    need(origin['manager_pid']==peer['credentials'][0] and origin['manager']==peer['identity'],'wrong manager')
    caller=origin['caller']
    need(caller==entry['caller'] and caller['cid']==entry['id']==expected['cid'] and
         all(caller[k]==expected[k] for k in ('boot','sha','exe','argv_sha')),'cleanup identity')
    need(entry['slot']==2 and 'error' not in entry and 'snapshot' not in entry and
         entry['args']==expected['prefix']+['delete','--force',entry['id']] and
         entry['runtime']==expected['runtime'],'cleanup command')
    need(entry['before']==result['after']==[expected['parent'],None] and
         type(result['rc']) is int and result['rc']==0,'cleanup result')
    return dict(manager_linked=True,production_eligible=False,terminal='INCONCLUSIVE')
