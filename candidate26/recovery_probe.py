"""Bounded synthetic recovery exercise on disposable hosts. No installation inputs."""
import json
import os
from pathlib import Path

from cell26 import base, cmd, execute, fingerprint, scratch
from runtime26 import policy
from event_bounds import bounds

PROGRAMS = {
    "oom": """import mmap
region = mmap.mmap(-1, 4352 * 1024**2, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
for offset in range(0, len(region), mmap.PAGESIZE):
    region[offset] = 1
raise RuntimeError('limit missing')
""",
    "disk_timeout": """import errno,os,subprocess,time
with open('/tmp/full', 'wb') as f:
    free = os.statvfs('/tmp')
    n = max(0, free.f_bavail * free.f_frsize - 32*1024**2)
    os.posix_fallocate(f.fileno(),0,n)
    try:
        os.posix_fallocate(f.fileno(),n,64*1024**2)
    except OSError as exc:
        if exc.errno != errno.ENOSPC:
            raise
        print('ENOSPC',flush=True)
    else:
        raise RuntimeError('disk limit missing')
    subprocess.Popen(['/usr/local/bin/python','-I','-c','import time; time.sleep(220)'])
    time.sleep(220)
""",
    "recovery": """import os
assert not os.path.exists('/tmp/full')
print('fresh')
""",
}


def exercise(version, image, stage, output):
    record = dict(synthetic=True, admission_probe=True, stage=stage, image=image,
                  python_version=version, execution_id=version+'-'+stage,
                  commit=os.environ['GITHUB_SHA'], run_id=os.environ['GITHUB_RUN_ID'],
                  attempt=os.environ['GITHUB_RUN_ATTEMPT'], fingerprint=fingerprint)
    try:
        available = next(line for line in Path('/proc/meminfo').read_text().splitlines()
                         if line.startswith('MemAvailable:'))
        record['host_mem_available'] = int(available.split()[1])*1024
        if stage == 'oom' and record['host_mem_available'] < policy['memory'] + 2*1024**3:
            raise RuntimeError('insufficient memory reserve')
        with scratch(record) as root:
            proc = execute(root,record,[image,'python','-I','-B','-c',PROGRAMS[stage]],lifetime_image=image)
        record['intervals'] = bounds(record)
        if proc.returncode != (0 if stage == 'recovery' else 137):
            raise RuntimeError('unexpected exit')
        if record['state']['OOMKilled'] != (stage == 'oom'):
            raise RuntimeError('runtime OOM mismatch')
        if bool(record['parent_delta']['oom_kill']) != (stage == 'oom'):
            raise RuntimeError('kernel OOM mismatch')
        if bool(record.get('timeout')) != (stage == 'disk_timeout'):
            raise RuntimeError('timeout mismatch')
        if stage == 'disk_timeout':
            if record['elapsed'] < policy['timeout'] or 'ENOSPC' not in proc.stdout:
                raise RuntimeError('compound evidence')
            if record['after'][0] > 64*1024**2:
                raise RuntimeError('disk evidence')
        if stage == 'recovery' and proc.stdout.strip() != 'fresh':
            raise RuntimeError('isolation')
        print(record['execution_id'],record['elapsed'],record['parent_delta'],flush=True)
    finally:
        with (output/(record['execution_id']+'.json')).open('x') as stream:
            json.dump(record,stream)


if __name__=='__main__':
    output = Path(os.environ['RUNNER_TEMP'])/'recovery'
    output.mkdir()
    for version,image in json.loads((base.parent/'audit25/images.json').read_bytes()).items():
        cmd('docker','pull','--platform','linux/amd64',image)
        exercise(version,image,'oom',output)
        if version=='3.13':
            exercise(version,image,'disk_timeout',output)
        exercise(version,image,'recovery',output)
