"""Bounded host timeout handling. The explicit long control never supplies an endpoint."""
import base64
from snapshot import need
from runtime26 import policy
NAME='deadline_control'
CONTROL="import time,sys;print('deadline-ready',flush=True);print('deadline-stderr',file=sys.stderr,flush=True);time.sleep(205)"
NS=1_000_000_000

def verify(row):
    d=row['deadline']
    stop=row['forced_signal']
    state=row['state']
    need(row['stage']==NAME and row['timeout'] is True and row['synthetic'] is True and
         row['production'] is False and not row.get('monitor_error'),'deadline scope')
    need(type(d['seconds']) is int and d['seconds']==policy['timeout']==180 and
         row['released']+180*NS<=d['observed_ns']<=stop['begin']<stop['end']<=d['drained_ns']<=row['checked'],'deadline order')
    need(d['before']['Running'] is True and d['before']['Pid']==row['pid']>1 and
         stop['container']==row['id']==stop['ack'] and stop['signal']=='KILL','termination binding')
    need(state['Pid']==0 and state['Running'] is False and state['Status']=='exited' and
         state['ExitCode']==row['attached']==137 and state['OOMKilled'] is False and
         not state['Error'] and not any(n for events in row['event_span'].values() for n in events.values()),
         'termination conflict')
    for k,want in [('stdout','deadline-ready\n'),('stderr','deadline-stderr\n')]:
        need(row[k]==want and row[k+'_b64']==base64.b64encode(want.encode()).decode() and
             want.encode().startswith(base64.b64decode(d['partial_'+k[3:]],validate=True)),'deadline logs')
