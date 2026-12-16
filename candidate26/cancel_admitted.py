"""Single predeclared, cancellable synthetic job. Never eligible for result merging."""
import json
import os
import signal
import sys
import time
from pathlib import Path
from cell26 import base, cmd, execute, scratch, fingerprint

VERSION = '3.13'
IMAGE = json.loads((base.parent/'audit25/images.json').read_bytes())[VERSION]
DEST = Path(os.environ['RUNNER_TEMP'])/'interruption'
PROGRAM = """import subprocess,sys,time
child=subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(170)'])
print('started',child.pid,flush=True)
time.sleep(165)
"""


def persist(name, data):
    with (DEST/name).open('x') as stream:
        json.dump(data,stream)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    record = dict(synthetic=True,admission_probe=True,stage='cancel_admitted',image=IMAGE,
                  execution_id='cancel-'+os.environ['GITHUB_RUN_ID'],python_version=VERSION,
                  commit=os.environ['GITHUB_SHA'],run_id=os.environ['GITHUB_RUN_ID'],
                  attempt=os.environ['GITHUB_RUN_ATTEMPT'],fingerprint=fingerprint,
                  accepted=False,complete=False)
    if record['attempt'] != '1':
        raise RuntimeError('no rerun')
    if sys.argv[1:] == ['prepare']:
        DEST.mkdir()
        cmd('docker','pull','--platform','linux/amd64',IMAGE)
        persist('before.json',record)
        return
    if sys.argv[1:] != ['execute'] or json.loads((DEST/'before.json').read_bytes()) != record:
        raise RuntimeError('checkpoint binding')

    def stop(signum,frame):
        if 'cancel_signal' not in record:
            record.update(cancel_signal=signum,cancel_at=time.monotonic())

    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,stop)
    try:
        with scratch(record) as root:
            execute(root,record,[IMAGE,'python','-I','-B','-c',PROGRAM],lifetime_image=IMAGE)
    except BaseException as error:
        record['interruption_error']=repr(error)
        raise
    finally:
        record['end_at']=time.monotonic()
        record['volume_absent']=not Path(record['quarantine']).exists()
        record['mount_absent']=not os.path.ismount(root) if 'root' in locals() else None
        if 'parent' in record:
            parent=Path('/sys/fs/cgroup')/record['parent']
            record['residual_scopes']=sorted(p.name for p in parent.glob('*.scope'))
        try:
            if record.get('cancel_signal'):
                from volume_guard import claim
                record['next_claim_blocked'] = False
                try:
                    with claim({}):
                        raise RuntimeError('unsafe reuse after cancellation')
                except RuntimeError as exc:
                    if str(exc) != 'prior volume not released':
                        raise
                    record['next_claim_blocked'] = True
        finally:
            persist('after.json',record)
        print(json.dumps({k:record.get(k) for k in
              ('cancel_signal','payload_released','removed','anchor_removed','cleanup','volume_absent',
               'mount_absent','residual_scopes','accepted')}),flush=True)
    if not record.get('cancel_signal'):
        raise RuntimeError('cancellation not observed')
    raise SystemExit(128+record['cancel_signal'])


if __name__=='__main__':
    main()
