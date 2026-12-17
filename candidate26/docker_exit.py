"""A Docker exit observation cannot certify terminal kernel counters."""
import re
from datetime import datetime,timezone

def instant(value):
    if type(value) is not str:
        raise ValueError('runtime timestamp type')
    m=re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z',value)
    if not m:
        raise ValueError('runtime timestamp')
    sec=datetime.strptime(m[1],'%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
    if sec.year<1970:
        raise ValueError('runtime timestamp unset')
    return sec,int((m[2] or '').ljust(9,'0'))

def verified(state):
    normal=dict(Status='exited',Running=False,Paused=False,Restarting=False,Dead=False,Pid=0,Error='')
    return (type(state) is dict and
            all(type(state.get(k)) is type(v) and state[k]==v for k,v in normal.items())
            and type(state.get('OOMKilled')) is bool and type(state.get('ExitCode')) is int
            and instant(state.get('StartedAt')) < instant(state.get('FinishedAt')))

def match(info,cid,record):
    state=info['State']
    if (info['Id']!=cid or info['Config']['Image']!=record['image'] or not verified(state)
            or ('attach_status' in record and (type(record['attach_status']) is not int
                or record['attach_status']!=state['ExitCode']))):
        raise RuntimeError('exit mismatch')
    for field in ('state_at_read_loss','attached_exit','waited_exit'):
        if field in record:
            prior=record[field]
            if not verified(prior) or prior!=state:
                raise RuntimeError('runtime changed after '+field)
    return state
