"""Read namespace metadata from a trusted process before releasing synthetic payloads."""
import json
from runtime26 import cmd

# No target code has executed. Only inspect access flags, never create files.
INSPECT = """import os,json,stat
with open('/proc/self/mountinfo') as f:
    lines = f.read().splitlines()
with open('/proc/self/status') as f:
    status = dict(line.strip().split(':',1) for line in f if ':' in line)
paths = [l.split()[4] for l in lines]
print(json.dumps(dict(lines=lines, writable={p:os.access(p,os.W_OK) for p in paths},
    character_devices=[p for p in paths if os.access(p,os.W_OK) and stat.S_ISCHR(os.stat(p).st_mode)],
    uid=os.geteuid(), gid=os.getegid(), cap=status['CapEff'].strip(),
    no_new_privs=status['NoNewPrivs'].strip(), seccomp=status['Seccomp'].strip(),
    mount_ns=os.readlink('/proc/self/ns/mnt'), init_ns=os.readlink('/proc/1/ns/mnt'))))
"""

def inspect(cid,record):
    raw=cmd('docker','exec','--user=65534:65534',cid,'/usr/local/bin/python','-I','-S','-B','-c',INSPECT)
    evidence=record['namespace_before_release']=json.loads(raw)
    validate(evidence,record['stage'])


def validate(evidence,stage):
    if (evidence['uid']!=65534 or evidence['gid']!=65534 or int(evidence['cap'],16)
            or evidence['no_new_privs']!='1' or evidence['seccomp']!='2'
            or evidence['mount_ns']!=evidence['init_ns']):
        raise ValueError('namespace identity')
    flags={}
    for line in evidence['lines']:
        head,tail=line.split(' - ',1)
        fields=head.split()
        path=fields[4]
        if path in flags:
            raise ValueError('multiple mount layers')
        flags[path]=set(fields[5].split(','))
    for path in ('/','/sys','/sys/fs/cgroup'):
        if 'ro' not in flags[path] or evidence['writable'][path]:
            raise ValueError('read-only system mount')
    for path in ('/tmp','/mnt/site','/mnt/stage2_report'):
        mode='ro' if path=='/mnt/site' and stage=='import_smoke_test' else 'rw'
        if not {mode,'nosuid','nodev'} <= flags[path] or evidence['writable'][path] != (mode=='rw'):
            raise ValueError('volume mount')
    if not {'ro','nosuid','nodev','noexec'} <= flags['/dev/mqueue'] or evidence['writable']['/dev/mqueue']:
        raise ValueError('message queue mount')
    for path,options in flags.items():
        if path in ('/tmp','/mnt/site','/mnt/stage2_report'):
            continue
        if 'rw' in options and evidence['writable'][path]:
            # procfs and character devices do not offer regular-file storage.
            if path in evidence.get('character_devices',[]) and path.startswith(('/proc/', '/dev/')):
                continue
            raise ValueError('unexpected writable mount '+path)
