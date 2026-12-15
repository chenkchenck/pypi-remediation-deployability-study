"""Conservative postflight for the bracketed host path. No approval capability."""
from diagnose import diagnose
from runtime26 import deltas

def postflight(r):
    stage=r['stage']
    s=r.get('state',{})
    flags=[]
    log={k:r.get(k,'') for k in ('stdout','stderr')}
    log['exit_code']=s.get('ExitCode')
    signals=diagnose(dict(failure_stage=stage,failure_category='timeout' if r.get('timeout') else None,
        evidence_manifest=dict(stage_logs={stage:log},network_denied_events=r.get('network_denied_events',[]))),
        s.get('OOMKilled'))
    flags.extend(signals['failure_causes'])
    for key in ('monitor_error','measurement_tool_error','audit_integrity_error'):
        if r.get(key):flags.append(key)
    if not (s.get('Status')=='exited' and s.get('Running') is False and s.get('Pid')==0 and
            s.get('Error')=='' and type(s.get('ExitCode')) is int and type(s.get('OOMKilled')) is bool):
        flags.append('runtime_incomplete')
    if not (r.get('removed') is True and r.get('anchor_removed') is True):
        flags.append('teardown_unconfirmed')
    try:
        if r['cgroup']!='/'+r['parent']+'/docker-'+r['container']+'.scope' or not r['leaf_inode']:
            flags.append('identity')
        rows=r['samples']
        if not rows or deltas(rows)!=r['observed_delta']:raise ValueError('samples')
        enforced=False
        for row in rows:
            m=row['metrics']
            if not int(m['pids.current']):continue
            if (m['memory.max'],m['cpu.max'],m['pids.max'])==('4294967296','200000 100000','128'):
                enforced=True
            elif enforced:flags.append('limits_lost')
            else:flags.append('startup_limits_unconfirmed')
        if not enforced:flags.append('missing_limits')
        for k in ('oom','oom_kill','max'):
            n=r['parent_delta'][k]
            if type(n) is not int or n<0:raise ValueError('parent counters')
            if n:flags.append('parent_'+k)
        if s.get('OOMKilled') is True and not r['parent_delta']['oom_kill']:
            flags.append('oom_conflict')
        # Preserve events present before the first leaf sample separately from deltas.
        for field,event in [('memory.events','oom'),('memory.events','oom_kill'),('pids.events','max')]:
            vals=[int(dict(line.split() for line in row['metrics'][field].splitlines())[event]) for row in rows]
            if vals[0]<0 or vals!=sorted(vals) or vals[-1]>r['parent_delta'][event]:
                raise ValueError('counter disagreement')
            if vals[0]:flags.append('initial_'+event)
            if vals[-1]>vals[0]:flags.append('observed_'+event)
    except (TypeError,ValueError,KeyError,IndexError,AttributeError):
        flags.append('monitor_incomplete')
    # There is no approved terminal leaf attestor yet. Do not trust a string PASS.
    flags.append('leaf_terminal_unproven')
    invalid={'runtime_incomplete','teardown_unconfirmed','identity','monitor_incomplete','limits_lost',
             'missing_limits','monitor_error','measurement_tool_error','audit_integrity_error',
             'ENOSPC','runtime_confirmed_oom'}
    return dict(stage=stage,observed_exit=s.get('ExitCode'),signals=sorted(set(flags)),
                measurement_validity='invalid' if invalid.intersection(flags) else 'INCONCLUSIVE',
                installation_endpoint=None,import_endpoint=None,rule='bracket-host-v1')
