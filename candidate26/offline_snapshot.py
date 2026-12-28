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


def review(rows, stages, pins, loop):
    check([r['stage'] for r in rows] == list(stages), 'snapshot stages')
    inputs = Path(rows[0]['cache_sources']['/mnt/cache'])
    check(inputs.is_absolute() and inputs.name == 'inputs' and '..' not in inputs.parts,
          'snapshot root')
    for i, row in enumerate(rows):
        check(row["quota_device"] == row["expected_loop"] == loop, "quota device changed")
        mounts = {'/mnt/cache': str(inputs)}
        if i not in (4, 5):
            mounts['/mnt/offline_cache'] = str(inputs.parent / ('offline' if i >= 6 else 'empty'))
            expected = pins if i >= 6 else {}
            check(row.get('offline_before') == row.get('offline_after') == expected,
                  'snapshot drift')
        review_binds(row, row["mounts"], inputs.parent, mounts)
        check(row['cache_sources'] == mounts and
              [arg for arg in row['launch'] if arg.startswith('--volume=')] ==
              [f'--volume={src}:{dest}:ro' for dest, src in mounts.items()], 'snapshot mount')


def review_binds(row, docker_mounts, root, caches):
    """Replay Docker bind identity against the payload namespace before release."""
    expected = {'/tmp': ('tmp', True), '/mnt/stage2_report': ('report', True),
                '/mnt/site': ('site', row['stage'] != 'import_smoke_test')}
    for dest, source in caches.items():
        check(Path(source).parent == root, 'cache volume')
        expected[dest] = (Path(source).name, False)
    observed = {m['Destination']:m for m in docker_mounts}
    check(len(observed) == len(docker_mounts) and observed.keys() == expected.keys(),
          'bind inventory')
    ns = row['namespace_before_release']
    seen = set()
    for line in ns['lines']:
        left, right = line.split(' - ', 1)
        fields = left.split()
        dest = fields[4]
        if dest not in expected:
            check(not any(dest.startswith(d+'/') or dest == d
                          for d in ('/mnt/cache','/mnt/offline_cache','/tmp','/mnt/site','/mnt/stage2_report')),
                  'unexpected nested mount')
            continue
        name, writable = expected[dest]
        mount = observed[dest]
        check(mount['Source'] == str(root/name) and mount['RW'] is writable
              and mount['Type'] == 'bind' and mount['Propagation'] == 'rprivate',
              'Docker bind identity')
        flags = set(fields[5].split(','))
        check(dest not in seen and fields[2] == row['quota_device']
              and fields[3] == '/'+name and right.split()[0] == 'ext4'
              and flags & {'ro','rw'} == ({'rw'} if writable else {'ro'})
              and {'nosuid','nodev'} <= flags and ns['writable'][dest] is writable,
              'namespace bind identity')
        seen.add(dest)
    check(seen == expected.keys(), 'namespace bind inventory')
