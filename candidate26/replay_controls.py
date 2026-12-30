"""Offline only. Caller supplies independently verified GitHub identities."""
import hashlib
import io
import re
import tempfile
from pathlib import Path
import json
import zipfile

import adverse
import outcome_guard as guard
import pipeline_export as pipeline
import dependency_chain
from measurement_review import evaluate, PLATFORM
from stage_review import require


def replay(path, digest, commit, run, *, proxy):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, 'artifact hash')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(len(set(z.namelist())) == len(z.namelist()), 'duplicate member')

        def read(name):
            return json.loads(z.read(name), object_pairs_hook=guard.unique)

        files = {}
        cells = {}
        seen = set()
        for version, image in adverse.IMAGES.items():
            for mode in ([None] if proxy else adverse.CASES):
                stem = 'joined/' + version if proxy else 'adverse/' + version + '-' + mode
                c = read(stem + '.json')
                require(c['synthetic'] is True and c['cleanup'] is True and c['image'] == image
                        and c['fingerprint'] == adverse.fingerprint and c['key'][1] == version,
                        'cell binding')
                for row in [c, *c['records']]:
                    require(row['run_id'] == str(run) and row['attempt'] == '1'
                            and row['commit'] == commit, 'run binding')
                for row in c['records']:
                    uid = row['execution_id']
                    require(uid and uid not in seen and row['python_version'] == version
                            and row['image'] == image, 'stage binding')
                    seen.add(uid)
                if proxy:
                    pipeline.validate(c, adverse.stages, dependency_chain.PINS)
                    pipeline.verify_host_reviews(c)
                    uid = c['cell_id']
                    require(re.fullmatch('[0-9a-f]{32}', uid), 'cell directory')
                    prefix = f'joined/{uid}/'
                    members = {str(i) for i in range(len(dependency_chain.sources()))}
                    require({n[len(prefix):] for n in z.namelist() if n.startswith(prefix)}
                            == members, 'transfer inventory')
                    with tempfile.TemporaryDirectory() as temp:
                        folder = Path(temp) / uid
                        folder.mkdir()
                        for name in members:
                            data = z.read(prefix + name)
                            (folder / name).write_bytes(data)
                        pipeline.verify_transfers(Path(temp), c)
                    for row in c['records']:
                        pipeline.verify_admission(row)
                else:
                    require(c['mode'] == mode and c['key'][0] == 'synthetic-' + mode, 'case')
                    for suffix in ('.json', '.audit.json'):
                        name = stem + suffix
                        files[name.removeprefix('adverse/')] = guard.sha(z.read(name))
                    audit = dict(adverse.review(c), archive_sha256=files[stem.removeprefix('adverse/') + '.json'])
                    require(guard.encode(audit) == guard.encode(read(stem + '.audit.json')), 'review')
                cells[c['key'][0], version, PLATFORM] = c
        base = 'joined-export/synthetic' if proxy else 'adverse/diagnostic'
        result = evaluate(cells, z.read(base + '.jsonl'), z.read(base + '.csv'), proxy=proxy)
        saved = read('joined-export/measurement.json' if proxy else base + '.review.json')
        if not proxy:
            expected = set(files) | {'diagnostic.csv', 'diagnostic.jsonl', 'diagnostic.review.json'}
            require({n.removeprefix('adverse/') for n in z.namelist() if n.startswith('adverse/')}
                    == expected, 'cell inventory')
            # The producer uses check=True. A nonzero, missing or boolean status
            # cannot attest a completed export. Bind both raw and sidecar bytes.
            result.update(scope="synthetic", run=str(run), commit=commit, attempt="1",
                          files=files, export_exit=0)
        require(result['production_eligible'] is False and
                guard.encode(saved) == guard.encode(result), 'export')
        return len(cells), len(seen)
