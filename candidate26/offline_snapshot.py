"""Host-only, wheel-only handoff. Callers supply independent pins and sizes."""
import hashlib
import os
import stat
from pathlib import Path


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def directory_ok(folder, mode):
    info = folder.lstat()
    return (folder.resolve(strict=True) == folder and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode)


def verify(folder, pins, sizes):
    check(directory_ok(folder, 0o555) and set(sizes) == set(pins)
          == {p.name for p in folder.iterdir()}, 'offline inventory')
    observed = {}
    for name, pin in pins.items():
        path = folder / name
        info = path.lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
              and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o444
              and info.st_size == sizes[name], 'offline identity')
        observed[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        check(observed[name] == pin, 'offline identity')
    return observed


def seal(folder, pins, payloads):
    check(directory_ok(folder, 0o755) and not any(folder.iterdir()), 'offline directory')
    check(pins.keys() == payloads.keys(), 'offline inventory')
    for name, raw in payloads.items():
        check(Path(name).name == name and name.endswith('.whl')
              and hashlib.sha256(raw).hexdigest() == pins[name], 'offline identity')
    for name, raw in payloads.items():
        with (folder / name).open('xb') as f:
            f.write(raw)
            f.flush()
            os.fchmod(f.fileno(), 0o444)
    folder.chmod(0o555)
    sizes = {name: len(raw) for name, raw in payloads.items()}
    verify(folder, pins, sizes)
    return sizes


def review(rows, stages, pins):
    check([r['stage'] for r in rows] == list(stages), 'snapshot stages')
    inputs = Path(rows[0]['cache_sources']['/mnt/cache'])
    check(inputs.is_absolute() and inputs.name == 'inputs' and '..' not in inputs.parts,
          'snapshot root')
    for i, row in enumerate(rows):
        mounts = {'/mnt/cache': str(inputs)}
        if i not in (4, 5):
            mounts['/mnt/offline_cache'] = str(inputs.parent / ('offline' if i >= 6 else 'empty'))
            expected = pins if i >= 6 else {}
            check(row.get('offline_before') == row.get('offline_after') == expected,
                  'snapshot drift')
        check(row['cache_sources'] == mounts and
              [arg for arg in row['launch'] if arg.startswith('--volume=')] ==
              [f'--volume={src}:{dest}:ro' for dest, src in mounts.items()], 'snapshot mount')
