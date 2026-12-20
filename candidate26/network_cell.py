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


OWNER='org.stage2.synthetic.claim'


def owned_empty(name,key,nid):
    # A timed-out create may still have completed. Never delete by name,
    # or infer absence from a failed inspect. Pin the random host claim.
    entry,=json.loads(cmd('docker','network','inspect',nid or name))
    actual=entry['Id']
    require(re.fullmatch('[a-f0-9]{64}',actual) and (nid is None or actual==nid)
            and entry['Name']==name and entry['Scope']=='local'
            and entry['Driver']=='bridge' and entry['Internal'] is True
            and entry['Labels'].get(OWNER)==key and entry['Containers']=={},
            'network ownership')
    return dict(id=actual,name=name,claim=key,recovered=nid is None,
                at=time.monotonic(),inspection=entry)


def retire(record,name,key,nid=None):
    proof=record['network_retiring']=owned_empty(name,key,nid)
    actual=proof['id']
    cmd('docker','network','rm',actual)
    require(not cmd('docker','network','ls','-q','--no-trunc','--filter','id='+actual),
            'residual network')
    record.update(network_removed=True,network_removed_at=time.monotonic())


@contextmanager
def isolated(record, name, path, review):
    """Only an existing synthetic driver supplies the Docker arguments and review."""
    require(record.get('synthetic') is True and record.get('production_eligible') is False
            and re.fullmatch('fixture26-[a-f0-9]{32}',name),'synthetic network')
    try:
        with claim(record):
            record['network_requested_at']=time.monotonic()
            key=record['volume_guard']['binding']['id']
            try:
                nid=cmd('docker','network','create','--internal','--label',OWNER+'='+key,name)
                require(re.fullmatch('[a-f0-9]{64}',nid),'network identity')
                record['network_id']=nid
            except BaseException:
                try:
                    retire(record,name,key)
                except Exception as exc:
                    record['network_recovery_error']=repr(exc)
                # Even confirmed recovery cannot release a failed claim.
                raise
            try:
                record['network_admitted']=owned_empty(name,key,nid)
                with allocated(record) as root:
                    yield root
            finally:
                retire(record,name,key,nid)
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
