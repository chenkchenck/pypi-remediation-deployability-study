"""Only appended synthetic controls. No network clients or package outcomes."""
import ast
from pathlib import Path
from snapshot import need
from receipt_diagnostics import project

NAMES=('exit137','pids','oom')

def programs():
    here=Path(__file__).resolve().parent
    path=here/'admission_probe.py'
    if not path.exists():path=here.parent/'admission_probe.py'
    source,=[ast.literal_eval(n.value) for n in ast.parse(path.read_bytes()).body
             if isinstance(n,ast.Assign) and n.targets[0].id=='programs']
    return {k:source[k] for k in NAMES}

def verify(row):
    name=row['stage']
    need(name in NAMES and row['production'] is False and row['synthetic'] is True
         and not row.get('timeout') and 'forced_signal' not in row,'pressure scope')
    events=row['event_span']
    mem=events['memory.events']
    oom=name=='oom'
    pid=name=='pids'
    need(row['state']['OOMKilled'] is oom and row['attached']==(0 if pid else 137)
         and row['stdout']==('limit 127\n' if pid else '') and row['stderr']=='','pressure outcome')
    need(events['pids.events']=={'max':int(pid)} and
         all(type(mem[k]) is int and (mem[k]>0 if oom else mem[k]==0) for k in ('oom','max'))
         and mem['oom_kill']==int(oom)
         and all(mem[k]==0 for k in ('low','high','sock_throttled')),'pressure counters')
    if oom:
        need(type(row['host_available_kib']) is int and row['host_available_kib']>=7*1024**2,'host memory')
    need(mem['oom_group_kill'] in ((0,1) if oom else (0,)),'group kill')
    diag=project(row)
    expected={'exit137':['termination_without_oom_proof'],'pids':['kernel_pid_limit'],
              'oom':['runtime_confirmed_oom','kernel_oom_event','memory_limit_pressure']}
    need(diag['flags']==expected[name]+['terminal_unresolved'] and
         diag['installation_endpoint'] is diag['import_endpoint'] is None
         and diag['measurement_validity']=='review' and diag['production_eligible'] is False,'pressure classification')
