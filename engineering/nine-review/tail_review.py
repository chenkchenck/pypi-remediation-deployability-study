"""Separate raw callback review. Synthetic evidence only."""
import pathlib,sys,json,copy
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import verify
from audit import get,version,commit,run,artifact
from continuity import data,closing,verify as continuous,require
from lifecycle import readback
continuous(data,closing)

def confirm(r,a,b,repeat):
    tail=b.get('tail')
    require(type(tail) is dict and 'error' not in tail,'tail unavailable')
    require('tail' not in repeat,'unexpected tail')
    first=a['snapshot']
    require(first['end']<tail['begin']<tail['end']<b['begin'],'tail chronology')
    ids={}
    one=readback(first,r['start']['group'],ids,0)
    two=readback(tail,r['start']['group'],ids,0)
    delta=two['cpu.stat'].pop('nr_periods')-one['cpu.stat'].pop('nr_periods')
    period=int(r['limits']['cpu.max'].split()[1])*1000
    require(period==100000000 and 0<=delta<=1+(tail['entries'][5][3]-first['entries'][4][3])//period,'timer')
    require(delta==r['journal']['tail_period_delta'],'timer receipt')
    require(one==two,'tail change')
    return dict(stage=r['stage'],execution_id=r['execution_id'],container=r['id'],run=run,
        attempt=1,commit=commit,artifact=artifact['id'],python=version,
        between_samples_ns=tail['begin']-first['end'],last_read_to_delegate_ns=b['begin']-tail['end'],
        last_read_to_absence_check_ns=b['checked']-tail['end'],
        last_peak_to_absence_check_ns=b['checked']-tail['entries'][4][3],
        last_cpu_to_absence_check_ns=b['checked']-tail['entries'][5][3],
        period_delta=delta,empty_usage_agrees=True,terminal='INCONCLUSIVE',production_eligible=False)
out=[]
for r,_,entry in data.values():
    b=get(r['id']+'/1/result')
    rep=get(r['id']+'/2/result')
    out.append(confirm(r,entry,b,rep))
    for mutate,reason in [(lambda x:x.pop('tail'),'tail unavailable'),
        (lambda x:x['tail'].update(error='ENODEV'),'tail unavailable'),
        (lambda x:x['tail'].update(end=x['begin']),'tail chronology'),
        (lambda x:x['tail']['entries'][4].__setitem__(2,'1'),'tail change'),
        (lambda x:x['tail']['entries'][5].__setitem__(1,[1,0]),'file identity')]:
        bad=copy.deepcopy(b)
        mutate(bad)
        try:confirm(r,entry,bad,rep)
        except ValueError as e:require(str(e)==reason,'wrong rejection')
        else:raise RuntimeError(reason)
pathlib.Path(version+'-tail.json').write_text(json.dumps(out,indent=2))
print(version,len(out),'paired readbacks',len(out)*5,'rejects')
