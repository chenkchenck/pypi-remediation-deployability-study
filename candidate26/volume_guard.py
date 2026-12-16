"""Runner job interlock. Not a durable authority or an experiment receipt."""
import hashlib
import json
import os
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path


def sync_folder(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, entry):
    raw = json.dumps(entry, sort_keys=True, allow_nan=False).encode()
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    sync_folder(path.parent)
    return hashlib.sha256(raw).hexdigest()


@contextmanager
def claim(record):
    """One host-only marker, retained on crash, ambiguous cleanup or cancellation."""
    folder = Path(os.environ['RUNNER_TEMP']) / 'stage2-volumes'
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('unsafe journal')
    sync_folder(folder.parent)
    active = folder / 'active.json'
    key = uuid.uuid4().hex
    binding = dict(id=key, run=os.environ['GITHUB_RUN_ID'], attempt=os.environ['GITHUB_RUN_ATTEMPT'],
                   commit=os.environ['GITHUB_SHA'], job=os.environ['GITHUB_JOB'],
                   execution=record.get('execution_id'), cell=record.get('key'))
    guard = record['volume_guard'] = dict(binding=binding, status='blocked')
    try:
        digest = save(active, dict(binding=binding, opened=time.monotonic()))
    except FileExistsError as error:
        raise RuntimeError('prior volume not released') from error
    guard.update(status='held', start_sha256=digest)
    start = folder / (key+'.start.json')
    os.link(active, start, follow_symlinks=False)
    sync_folder(folder)
    try:
        yield
        if record.get('cleanup') is not True or record.get('detached') is not True:
            raise RuntimeError('volume release unconfirmed')
        rows = [record, *record.get('records', [])]
        cancelled = any('cancel_signal' in row for row in rows)
        if (not stat.S_ISREG(active.lstat().st_mode) or not active.samefile(start)
                or hashlib.sha256(active.read_bytes()).hexdigest() != digest):
            raise RuntimeError('volume marker changed')
        decision = 'cancelled' if cancelled else 'clean'
        guard['end_sha256'] = save(folder/(key+'.end.json'), dict(binding=binding,
            start_sha256=digest, decision=decision, closed=time.monotonic(), path=record['quarantine'],
            recovered=record['host_recovered'], loop=record['loop']))
        if cancelled:
            guard['status'] = 'cancelled'
            return
        active.unlink()
        # The end receipt is already durable. A lost unlink after reboot can
        # only leave a stale, blocking marker, never an unconfirmed release.
        guard['status'] = 'released'
    except BaseException as exc:
        guard.update(status='incomplete', error_type=type(exc).__name__)
        raise


def loop_device(root, disk, sysfs=Path('/sys/dev/block')):
    dev = root.stat().st_dev
    key = f'{os.major(dev)}:{os.minor(dev)}'
    backing = sysfs/key/'loop/backing_file'
    if backing.read_text().rstrip('\n') != str(disk):
        raise RuntimeError('wrong loop backing')
    return key


def detached(key, sysfs=Path('/sys/dev/block')):
    path = sysfs/key/'loop/backing_file'
    for _ in range(30):
        try:
            path.read_text()
        except FileNotFoundError:
            # Require the sysfs view to remain accessible, not just a missing path.
            if not sysfs.is_dir() or not any(sysfs.iterdir()):
                raise RuntimeError('sysfs unavailable')
            return True
        time.sleep(.05)
    raise RuntimeError('loop still attached')
