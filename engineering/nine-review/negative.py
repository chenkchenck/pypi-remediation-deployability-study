import sys,pathlib; sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from continuity import verify,data,closing
from copy import deepcopy
verify(data,closing)
total=0
def reject(case,mutate,reason):
    global total
    records,close=deepcopy((data,closing))
    r,s,a=records[case]
    mutate(r,s['opening'],a,close)
    try:verify(records,close)
    except ValueError as exc:
        if str(exc)!=reason:raise
        print(case,reason)
        total+=1
    else:raise RuntimeError('accepted '+reason)
for case in data:
    reject(case,lambda r,o,a,c:o['init'].update(birth=0),'init identity')
    reject(case,lambda r,o,a,c:o['init']['threads'].append(r['pid']),'init identity')
    reject(case,lambda r,o,a,c:o.update(parent=[0,0]),'parent identity')
    reject(case,lambda r,o,a,c:r['closed'].update(counts={}),'removal drift')
    reject(case,lambda r,o,a,c:r['baseline']['pids.events'].update(max=999),'dirty start' if case=='metadata_verification' else 'gap')
reject('metadata_verification',lambda r,o,a,c:c.update(counts={}),'final gap')
print('rejected',total)
