"""Time envelope for observed cold synthetic cells only. Never a budget or a grant."""
from snapshot import need
from runtime26 import policy
from ancestry import expected_cases

NS=10**9
ORDER=expected_cases('--cold-nine')
STAGE=180
# Ten slots (including the extra offline check). Engineering allowances
# are separate from payload time and are not a measured production cost.
SETUP_AND_CONTROL=240
CLEANUP=60
CELL=len(ORDER)*STAGE+SETUP_AND_CONTROL+CLEANUP
READER=CELL+60
ANCHOR=CELL+60
ANCHOR_CMD=['python','-I','-S','-B','-c',f"import time;print('anchor-ready-v1',flush=True);time.sleep({ANCHOR})"]


def plan(start):
    need(type(start) is int and start>0 and len(ORDER)==10 and
         type(policy['timeout']) is int and policy['timeout']==STAGE and
         policy['production_enabled'] is False,'cold timing policy')
    return dict(start_ns=start,deadline_ns=start+CELL*NS,stage_seconds=STAGE,
                anchor_seconds=ANCHOR,observer_seconds=READER,cleanup_seconds=CLEANUP,
                order=list(ORDER),scope='synthetic',production_eligible=False)


def admit(start,name,now):
    need(name in ORDER and type(now) is int and now>=start,'cold release clock')
    remaining=len(ORDER)-ORDER.index(name)
    need(now+(remaining*STAGE+CLEANUP)*NS<=plan(start)['deadline_ns'],'insufficient observation window')


def review(doc,read,release):
    from request_window import canonical
    start=doc['start_ns']
    need(canonical(doc)==canonical(plan(start)) and type(release) is int and
         start<release<=doc['deadline_ns'],'cold cell deadline')
    peer=read('peer')
    anchor=read('anchor')
    need(anchor['command']==ANCHOR_CMD,'cold anchor')
    need(start<peer['begin']<peer['end']<release,'cold supervisor clock')
    prev=peer['begin']
    for name in ORDER:
        r=read(name+'.json')
        m=read('late-'+name+'.json')
        need(r['stage']==m['stage']==name and m['cell_start_ns']==start and
             r['anchor_before']==anchor and r['release_attempt_ns']==r['released'] and
             type(m['observer_seconds']) is int and m['observer_seconds']==READER and
             type(r['stage_seconds']) is int and r['stage_seconds']==STAGE and
             prev<r['start']['begin']<m['bound_ns']<r['released']<r['checked']<release
             and m['cell_released_ns']==release,'cold stage clock')
        admit(start,name,r['released'])
        prev=r['checked']
    need(prev<peer['end'],'cold supervisor clock')


def release_payload(start,row,pipe):
    import time
    need('released' not in row and 'release_attempt_ns' not in row and
         row['synthetic'] is True and row['production'] is False,'cold release scope')
    row['stage_seconds']=STAGE
    t=row['release_attempt_ns']=time.monotonic_ns()
    admit(start,row['stage'],t)
    need(pipe.write(b'G')==1,'release write')
    pipe.flush()
    # The timestamp bounds the start. A failed write or flush has no confirmed release.
    row['released']=t
    return STAGE
