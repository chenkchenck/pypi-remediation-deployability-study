"""Historical shadow evaluation. No fit, relabelling or statistical aggregation."""
from pathlib import Path
import csv, hashlib, json, re, sys
from collections import Counter
from diagnose import diagnose

def require(ok, reason):
    if not ok: raise ValueError(reason)

def bind(record, events):
    evidence=record['evidence_manifest']
    claimed={x for s in evidence['network_denied_events'] for x in re.findall(r'event_id=([a-f0-9]{32})',s)}
    require(len(claimed)==len(evidence['network_denied_events'])==len(events),'missing proxy event')
    for event in events:
        stage=event['stage']
        require(event['event_id'] in claimed and event['action']=='network_denied' and
                event['target_id']==record['target_id'] and event['python_version']==record['python_version'] and
                event['execution_id']==evidence['stage_logs'][stage]['execution_id'],'proxy binding')
        claimed.remove(event['event_id'])
    require(not claimed,'unmatched denial')

def classify(r,events,oom=None):
    d=diagnose(r,oom)
    flags=list(d['failure_causes'])
    evidence=r['evidence_manifest']
    logs=evidence['stage_logs']
    if evidence.get('measurement_tool_error') or any(l.get('measurement_tool_error') for l in logs.values()):
        flags.append('measurement_tool_error')
    try:bind(r,events)
    except (KeyError,ValueError):flags.append('audit_integrity_error')
    if r.get('failure_category')=='infrastructure_error' and not flags:flags.append('infrastructure_unresolved')
    if r.get('failure_category')=='unknown' and not flags:flags.append('unknown')
    if flags:d['measurement_validity']='review'
    if set(flags)&{'measurement_tool_error','audit_integrity_error','ENOSPC','runtime_confirmed_oom'}:
        d['measurement_validity']='invalid'
    d['failure_cause']='|'.join(flags) or r.get('failure_category') or 'none'
    d['failure_causes']=flags.copy()
    d['rule_version']='0.2.26-rc2'
    return d

def check_endpoint(r,install):
    if r['failure_stage']=='import_smoke_test' and r['stage_status']['build_and_installation']=='passed' and r['failure_category']=='package_failure':
        require(install=='success','post-install mapping')

def audit(root,out):
    records=[]; expected=0
    for name,file in [('flagged','diagnostic_matrix'),('controls','control_index')]:
        index=json.loads((root/(file+'.json')).read_bytes())
        require(index,'empty index')
        expected+=len(index)
        for x in index:
            d=root/('full'+x['python_version'].replace('.',''))
            line,=[b for b in (d/(name+'.jsonl')).read_bytes().splitlines(keepends=True)
                   if hashlib.sha256(b).hexdigest()==x['line_sha256']]
            r=json.loads(line)
            require((r['target_id'],r['python_version'])==(x['target_id'],x['python_version']),'identity')
            events=[]
            for stage,p in x['proxy_members'].items():
                if not p:continue
                data=(d/'proxy'/Path(p['member']).name).read_bytes()
                require(hashlib.sha256(data).hexdigest()==p['sha256'],'proxy digest')
                for e in map(json.loads,data.splitlines()):
                    require(e['stage']==stage and e['execution_id']==r['evidence_manifest']['stage_logs'][stage]['execution_id'],'stage')
                    if e['action']=='network_denied':events.append(e)
            bind(r,events)
            info=classify(r,events)
            records.append(dict(group=name,**{k:x[k] for k in ['artifact_id','raw_member','raw_sha256','line_number','line_sha256','target_id','python_version','canonical_name']},**info))
    require(len(records)==len({(r['target_id'],r['python_version']) for r in records})==expected,'coverage')
    with out.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]))
        w.writeheader()
        w.writerows(records)
    print(Counter((r['group'],r['measurement_validity']) for r in records))
    print(Counter((r['original_category'],r['failure_cause']) for r in records))
if __name__=='__main__':audit(Path(sys.argv[1]),Path(sys.argv[2]))
