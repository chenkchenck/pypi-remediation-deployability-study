"""Diagnostic-only guard. Does not provision a backend or grant host access."""
import os,stat,re
from pathlib import Path
from snapshot import need

def flags(base,uid=0):
    need(base.parent==Path('/var/tmp') and re.fullmatch(r'stage2[A-Za-z0-9]{8}',base.name),'private root')
    return checked(base,uid)

def checked(base,uid):
    st=base.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==uid and stat.S_IMODE(st.st_mode)==0o700
         and base.resolve(strict=True)==base,'root permissions')
    endpoint=base/'containerd.sock'
    st=endpoint.lstat()
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid==uid and st.st_nlink==1,'private socket')
    return ['--containerd='+str(endpoint),'--containerd-namespace='+base.name,
            '--containerd-plugins-namespace=plugins.'+base.name]

def verify_log(data,endpoint):
    lines=[line for line in data.splitlines() if 'Creating a containerd client' in line]
    need(len(lines)==1 and re.findall(r'(?:^| )address=([^ ]+)',lines[0])==[str(endpoint)],'backend address')

def launch_flags(base):
    args=flags(base)
    # Separate namespace and file ownership do not establish peer identity.
    # No owner-provisioned backend or trusted process binding is currently available.
    raise PermissionError('independent backend process and cleanup provenance required')
