"""Disposable Actions fixture. Preserve all observations even on failure."""
import json
import os
from pathlib import Path

from cell26 import base, cmd, execute, fingerprint, scratch

output = Path(os.environ["RUNNER_TEMP"]) / "admission"
output.mkdir()
programs = {
    "short": "print('started')",
    # Fixed, finite allocation. No forks or writes and no host OOM fallback.
    "oom": """blocks = []
for _ in range(65):
    blocks.append(bytearray(64 * 1024 * 1024))
raise RuntimeError('memory boundary not observed')
""",
    "exit137": "raise SystemExit(137)",
    "pids": """import os
children = []
r,w = os.pipe()
try:
    for i in range(130):
        pid = os.fork()
        if not pid:
            os.close(w)
            os.read(r,1)
            os._exit(0)
        children.append(pid)
except BlockingIOError:
    print('limit', len(children))
else:
    raise AssertionError('missing PID limit')
finally:
    os.close(w)
    for pid in children:
        os.waitpid(pid, 0)
"""
}
for version, image in json.loads((base.parent / "audit25/images.json").read_bytes()).items():
    cmd("docker", "pull", "--platform", "linux/amd64", image)
    for stage, program in programs.items():
        record = dict(synthetic=True, admission_probe=True, stage=stage, image=image,
                      python_version=version, execution_id=version+"-"+stage, fingerprint=fingerprint,
                      run_id=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                      commit=os.environ["GITHUB_SHA"])
        try:
            if stage == 'oom':
                memory = Path('/proc/meminfo').read_text()
                available, = [line for line in memory.splitlines() if line.startswith('MemAvailable:')]
                record['host_available_kib'] = int(available.split()[1])
                if available.split()[2]!='kB' or record['host_available_kib'] < 7*1024**2:
                    raise RuntimeError('insufficient host memory reserve')
            with scratch(record) as root:
                proc = execute(root, record, [image, "python", "-B", "-c", program], lifetime_image=image)
            if not (record["cleanup"] and record["removed"] and record["anchor_removed"]
                    and record["payload_released"] and record["admitted_at"] <= record["released_at"]):
                raise RuntimeError("incomplete execution")
            oom = stage == 'oom'
            if proc.returncode != (137 if stage in ("exit137","oom") else 0) or record["state"]["OOMKilled"] is not oom:
                raise RuntimeError("exit state")
            if any((record['parent_delta'][key]>0)!=oom for key in ('oom','oom_kill')):
                raise RuntimeError('kernel OOM disagreement')
            if (record["parent_delta"]["max"] > 0) != (stage == "pids"):
                raise RuntimeError("kernel PID event")
            if stage == "short" and proc.stdout.strip() != "started":
                raise RuntimeError("short payload")
        finally:
            with (output / (record["execution_id"]+".json")).open("x") as out:
                json.dump(record, out)
