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
    need('watch_failure' not in trace and 'failed_stage' not in trace and 'end' in trace,'watch incomplete')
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

CASES=('short','exit137','pids','oom','forced_stop')

def check_window(trace,labels):
    need('watch_failure' not in trace and 'failed_stage' not in trace and 'end' in trace,'watch incomplete')
    need(trace['before']==trace['after'] and trace['production_eligible'] is False,'unsettled peer')
    checks=trace.get('checks',[])
    need([name for name,_ in checks]==labels+['close'],'checkpoint inventory')
    times=[trace['begin']]+[t for _,t in checks]
    need(all(type(t) is int and t>0 for t in times) and
         all(a<b for a,b in zip(times,times[1:])) and times[-1]==trace['end'],'checkpoint order')
    return dict(checks)

def expected_cases(mode):
    if mode=='--anchored-disk':return CASES
    if mode=='--closed-pressure':
        from pressure import NAMES
        return expected_cases('--closed-nine')+NAMES
    if mode=='--closed-deadline':return expected_cases('--closed-nine')+('deadline_control',)
    if mode=='--cold-nine':
        nine=expected_cases('--closed-nine')
        return nine[:6]+('offline_byte_probe',)+nine[6:]
    if mode=='--closed-nine':
        offline=expected_cases('--offline-seven')
        return offline[:4]+expected_cases('--closed-pair')+offline[4:]
    if mode=='--closed-pair':return ('dependency_resolution','dependency_acquisition')
    need(mode=='--offline-seven','unknown case mode')
    return ('metadata_verification','artifact_acquisition','artifact_integrity_verification',
            'compatibility_inspection','build_and_installation','import_smoke_test','evidence_archival')

def verify_windows(outer,rows,mode='--anchored-disk'):
    """Additional necessary sequencing condition only, never grants authorization."""
    cases=expected_cases(mode)
    expected=['load']+[case+':'+step for case in cases for step in ('create','release','removed')]
    times=check_window(outer,expected)
    need([row['stage'] for row in rows]==list(cases) and len({row['id'] for row in rows})==len(cases),'case inventory')
    for row in rows:
        case=row['stage']
        inner=row['peer']
        local=check_window(inner,['release'])
        need(inner['before']==outer['before'],'manager changed')
        need(row['removed'] is True and row['synthetic'] is True and row['production'] is False,'case scope')
        need(times[case+':create']<inner['begin']<row['start']['begin']<row['start']['end']
             <times[case+':release']<local['release']<row['released']<row['checked']
             <inner['end']<times[case+':removed'],'release window')
    return dict(windows=len(rows),terminal='INCONCLUSIVE',production_eligible=False)
