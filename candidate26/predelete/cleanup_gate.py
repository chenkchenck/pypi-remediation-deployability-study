"""Read-only precondition for host cleanup. Never deletes or grants launch."""
import json, os, re, sys
from pathlib import Path


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate field')
    return result


def check(out, identity, image, root, disk, mounts):
    for path in (root, disk):
        require(re.fullmatch(r'/var/tmp/stage2[A-Za-z0-9]{8}', path), 'scope')
        require(os.fsencode(path) not in mounts, 'mount remains')
    require(root != disk and mounts.strip(), 'mount evidence')
    def load(name):
        return json.loads((out/name).read_bytes(), object_pairs_hook=unique)
    for name, expected in [('manager-shutdown', {'status':0, 'clean':True}),
                           ('shutdown.json', {'status':0, 'scope_exists':False})]:
        state = load(name)
        require(state == expected and
                all(type(state[k]) is type(v) for k,v in expected.items()), name)
    volume = load('volume')
    binding = volume['volume_guard']['binding']
    require(all(binding[k] == v for k, v in identity.items()) and
            binding['execution'] == volume['execution_id'] and
            binding['cell'] == volume['key'] == ['synthetic-private', image, 'linux/amd64'],
            'volume identity')
    require(volume.get('cleanup') is True and volume.get('detached') is True, 'volume incomplete')
    require(Path(volume['quarantine']).parent == Path(disk), 'volume directory')
    if any(k in volume for k in ('cold_cell','private_network','owned_peers','pending_peer')):
        require('proxy_removed' not in volume and volume['private_network']['removed'] is True
                and volume['private_network']['status']=='synthetic-closed'
                and len(volume['owned_peers'])==2 and volume['network_review']==dict(
                    network_id=volume['private_network']['id'],cell=volume['execution_id'],
                    scope='synthetic',production_eligible=False),'cold network incomplete')
    else:
        require(volume['proxy_removed'] is True, 'proxy remains')
    from cell26 import require_removed
    require_removed(volume)
    from diskprobe import journal
    journal(out, volume)


if __name__ == '__main__':
    base = Path(__file__).resolve().parent
    sys.path[:0] = [str(base), str(base/'host/candidate26') if (base/'host').is_dir() else str(base.parent)]
    out, image, root, disk = sys.argv[1:]
    identity = {k:os.environ['GITHUB_'+v] for k,v in
                [('run','RUN_ID'),('attempt','RUN_ATTEMPT'),('commit','SHA'),('job','JOB')]}
    check(Path(out), identity, image, root, disk, Path('/proc/self/mountinfo').read_bytes())
