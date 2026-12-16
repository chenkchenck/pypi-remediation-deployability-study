"""Hold the Runner-local interlock until private network teardown and raw capture."""
from contextlib import contextmanager
from pathlib import Path
import hashlib
import json
import os
import re
import time

from cell26 import allocated
from runtime26 import cmd
from volume_guard import claim, save


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def directory():
    return Path(os.environ['RUNNER_TEMP'])/'stage2-volumes'


def capture(record, path):
    guard = record['volume_guard']
    require(guard['status']=='held' and record.get('network_removed') is True
            and record.get('proxy_removed') is True and record.get('cleanup') is True
            and record.get('detached') is True, 'incomplete teardown')
    rows = record.get('records',[record])
    require(rows and all(r.get('removed') is True and r.get('anchor_removed') is True and
                         not r.get('cancel_signal') and not r.get('timeout') and
                         r['parent_watch']['status']=='recorded' for r in rows),'incomplete stage')
    sha = save(path,record)
    require(hashlib.sha256(path.read_bytes()).hexdigest()==sha,'raw readback')
    seal = dict(binding=guard['binding'],start_sha256=guard['start_sha256'],raw_sha256=sha,
                filename=path.name,at=time.monotonic(),network=record['network_id'],
                proxy=record['proxy_id'],executions=[r['execution_id'] for r in rows])
    save(directory()/(guard['binding']['id']+'.capture.json'),seal)


@contextmanager
def isolated(record, name, path, review):
    """Only an existing synthetic driver supplies the Docker arguments and review."""
    require(record.get('synthetic') is True and record.get('production_eligible') is False
            and re.fullmatch('fixture26-[a-f0-9]{32}',name),'synthetic network')
    try:
        with claim(record):
            record['network_requested_at']=time.monotonic()
            nid=record['network_id']=cmd('docker','network','create','--internal',name)
            require(re.fullmatch('[a-f0-9]{64}',nid),'network identity')
            try:
                with allocated(record) as root:
                    yield root
            finally:
                cmd('docker','network','rm',nid)
                require(not cmd('docker','network','ls','-q','--no-trunc','--filter','id='+nid),
                        'residual network')
                record.update(network_removed=True,network_removed_at=time.monotonic())
            review(record)
            capture(record,path)
        guard=record['volume_guard']
        require(guard['status']=='released' and not os.path.lexists(directory()/'active.json'),'release')
        end=directory()/(guard['binding']['id']+'.end.json')
        require(hashlib.sha256(end.read_bytes()).hexdigest()==guard['end_sha256']
                and json.loads(end.read_bytes())['decision']=='clean','receipt drift')
    except BaseException as exc:
        record.update(failure=repr(exc),complete=False)
        save(path.with_suffix('.incomplete.json'),record)
        raise
