"""Nine-stage offline synthetic replay under host admission."""
import os
import tempfile
from pathlib import Path
from rehearsal import prepare, replay, IMAGES

dest = Path(os.environ['RUNNER_TEMP']) / 'admitted'
dest.mkdir()
with tempfile.TemporaryDirectory() as directory:
    temp = Path(directory)
    path = prepare(temp)
    for version, image in IMAGES.items():
        replay(temp, path, version, image, dest, admitted=True)
