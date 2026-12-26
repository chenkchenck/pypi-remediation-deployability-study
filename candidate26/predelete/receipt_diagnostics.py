"""Diagnostic projection after host replay. No production endpoint can be issued here."""
from hashlib import sha256
import json
from snapshot import need
from diagnose import diagnose

def project(row):
    state=row['state']
    code=row['attached']
    need(type(code) is int and type(state['ExitCode']) is int and state['Running'] is False and state['ExitCode']==code and state['Status']=='exited'
         and not state['Error'] and state['Pid']==0,'runtime incomplete')
    oom=state['OOMKilled']
    events=row['event_span']
    memory=events['memory.events']
    pid=events['pids.events']['max']
    need(oom is (memory['oom_kill']>0),'runtime disagreement')
    log=dict(stdout=row['stdout'],stderr=row['stderr'],exit_code=code)
    stage=row['stage']
    raw=diagnose(dict(failure_stage=stage,failure_category='timeout' if row.get('timeout') else row.get('failure_category'),
                      evidence_manifest=dict(stage_logs={stage:log},network_denied_events=row.get('network_denied_events',[]))),oom)
    flags=list(raw['failure_causes'])
    flags.extend(k for k in ('monitor_error','measurement_tool_error','audit_integrity_error') if row.get(k))
    if pid:flags.append('kernel_pid_limit')
    if memory['oom']:flags.append('kernel_oom_event')
    if memory['max']:flags.append('memory_limit_pressure')
    if 'forced_signal' in row:
        s=row['forced_signal']
        need(s['container']==s['ack']==row['id'] and s['signal']=='KILL'
             and row['released']<s['begin']<s['end']<row['checked'],'signal receipt')
        flags.append('host_kill_acknowledged')
    need(row['retained']['terminal']=='INCONCLUSIVE' and
         row['retained']['production_eligible'] is False,'terminal override')
    flags.append('terminal_unresolved')
    return dict(stage=stage,execution_id=row['execution_id'],raw=raw,flags=flags,
                measurement_validity='review',production_eligible=False,
                installation_endpoint=None,import_endpoint=None)

def export(records,cases,volume,identity):
    need(tuple(records)==tuple(cases) and len(volume['records'])==len(cases)>0,'inventory')
    cell=volume['execution_id']
    seen={cell}
    result=[]
    for stage,receipt in zip(cases,volume['records']):
        payload=records[stage]
        row=json.loads(payload)
        need(row['production'] is False and row['synthetic'] is True and
             all(row[k]==v for k,v in identity.items()) and row['joined_cell']==cell and
             row['target_id']=='synthetic-'+cell and row['resource_sha256']==volume['fingerprint'],'binding')
        uid=row['execution_id']
        need(uid not in seen and uid==receipt['execution_id'] and stage==row['stage']==receipt['stage']
             and receipt['container']==row['id'] and receipt['removed'] is row['removed'] is True
             and row['group_removed'] is True,'receipt')
        seen.add(uid)
        result.append(dict(project(row),source_sha256=sha256(payload).hexdigest()))
    return dict(scope='synthetic',identity=identity,cell=cell,resource_sha256=volume['fingerprint'],
                stages=result,production_eligible=False,decision='HOLD')
