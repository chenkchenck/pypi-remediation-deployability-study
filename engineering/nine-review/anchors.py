import sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from continuity import verify,data,closing,require,get
from audit import base
import copy
def check(rows,anchor,removed):
    require(anchor['id']==removed,'anchor not removed')
    require(anchor['membership']=='0::/'+base.name+'/'+anchor['id'],'membership')
    for r,start,entry in rows.values():
        require(r['anchor_before']==r['anchor_release']==r['anchor_final']==anchor,'anchor changed')
        require(r['id']!=anchor['id'] and r['pid']!=anchor['pid'],'collision')
        parent,leaf=anchor['group']
        require([parent,start['opening']['parent']]==r['allocation'] and start['opening']['parent']==entry['before'][0],'shared parent')
        require(len({parent[1],leaf[1],r['start']['group'][1]})==3,'leaf collision')
    return verify(rows,closing)
anchor=get('anchor')
removed=get('anchor-removed')
print(check(data,anchor,removed))
count=0
for case in data:
    for key in ('anchor_before','anchor_release','anchor_final'):
        bad=copy.deepcopy(data)
        bad[case][0][key]['birth']+=1
        try:check(bad,anchor,removed)
        except ValueError as e:
            if str(e)!='anchor changed':raise
            count+=1
        else:raise ValueError('false accept')
require(count==27,'test coverage')
print('anchor mutations rejected',count)
