"""Read-only engine checks. No changes to the daemon or host."""
import json,os
from pathlib import Path
from request_window import require
from runtime26 import policy
from cold_seal import daemon

FIELDS=['CgroupDriver','CgroupVersion','SecurityOptions','MemoryLimit','SwapLimit','PidsLimit','CpuCfsQuota','CpuCfsPeriod']


def facts(cmd):
    engine=daemon(cmd)
    info=json.loads(cmd('info','--format','{{json .}}'))
    require(info['ID']==engine,'inspect engine')
    data=dict(engine=engine,**{k:info[k] for k in FIELDS})
    require(daemon(cmd)==engine,'engine changed')
    return data


def blockers(data):
    result=[]
    if data['CgroupDriver'] not in ('systemd','cgroupfs') or data['CgroupVersion']!='2':
        result.append('cgroup-v2-driver')
    if any('rootless' in entry or 'userns' in entry for entry in data['SecurityOptions']):
        result.append('incompatible-uid-mapping')
    for k in FIELDS[3:]:
        if data[k] is not True:result.append(k)
    return result


def pair(private,upstream,volume):
    engines=[facts(cmd) for cmd in (private,upstream)]
    volume['daemon_facts']=engines
    require(engines[0]['engine']!=engines[1]['engine'],'same engine')
    require(not any(blockers(d) for d in engines),'unsupported resource enforcement')
    return [d['engine'] for d in engines]


if __name__=='__main__':
    from handoff_trial import docker
    d=facts(docker)
    disk=os.statvfs(Path.cwd())
    total=disk.f_blocks*disk.f_frsize
    free=disk.f_bavail*disk.f_frsize
    reasons=blockers(d)
    if free<policy['nominal_bytes']+policy['host_reserve']:reasons.append('host-disk')
    if not os.access('/sys/fs/cgroup',os.W_OK):reasons.append('no-delegation')
    print(json.dumps(dict(observed=d,capacity=total,free=free,minimum=policy['min_free_bytes'],
        allocation_plus_reserve=policy['nominal_bytes']+policy['host_reserve'],
        blockers=reasons,production_eligible=False),indent=2))
    raise SystemExit(1 if reasons else 0)


def preflight(private,upstream,volume,root,image):
    """Before reserving the prefix or creating any network. No automatic fallback."""
    from cold_schedule import binding
    from diskprobe import point
    from runtime26 import admission
    h=binding(volume,image)
    require(not volume['records'] and not volume.get('inputs') and
            volume['synthetic'] is True and volume['production_eligible'] is False and
            'daemon_facts' not in volume,'fresh synthetic volume')
    ids=pair(private,upstream,volume)
    require(os.geteuid()==0 and os.access('/sys/fs/cgroup',os.W_OK),'host cgroup control')
    volume['cold_admission']=admission(root,root.parent/'disk')
    point(root,volume)
    environments=[]
    for cmd in (private,upstream):
        info,=json.loads(cmd('image','inspect',image))
        require(info['Id']==image and info['Os']=='linux' and info['Architecture']=='amd64'
                and not info['Config'].get('Volumes'),'engine image')
        environments.append(sorted(info['Config']['Env']))
    require(environments[0]==environments[1] and
            any(v.startswith('PYTHON_VERSION='+h['python_version']+'.') for v in environments[0]),
            'engine environment')
    return ids,environments[0]
