"""Nine-stage offline synthetic replay under host admission."""
import json
import os
import tempfile
from pathlib import Path
from rehearsal import prepare, replay, IMAGES, stages
from stage_review import summarize

dest = Path(os.environ['RUNNER_TEMP']) / 'admitted'
dest.mkdir()
with tempfile.TemporaryDirectory() as directory:
    temp = Path(directory)
    path = prepare(temp)
    for version, image in IMAGES.items():
        replay(temp, path, version, image, dest, admitted=True)
        source = dest / (version+'.json')
        cell = json.loads(source.read_bytes())
        report = summarize(cell, stages)
        with (dest / (version+'.diagnostic.json')).open('x') as stream:
            json.dump(report, stream, sort_keys=True, allow_nan=False)
        if (report['measurement_validity'] != 'INCONCLUSIVE' or
                any(set(r['signals'])-{'leaf_read_loss','leaf_terminal_unproven'} for r in report['stages'])):
            raise RuntimeError('unexpected fixture signals')
        print(version, 'diagnostic only, terminal evidence INCONCLUSIVE', flush=True)
