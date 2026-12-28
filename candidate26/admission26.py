"""Synthetic host handshake. The target command only starts after the host admits it."""
from contextlib import ExitStack
import json
import subprocess
import time
from pathlib import Path

from runtime26 import METRICS, cmd, policy, space, deltas
from scope26 import hierarchy, runtime_contract, sample, read_metrics
import errno
import os

# Isolated Python ignores user files and startup environment. Replace the process
# rather than keeping a supervisor inside the target's PID and memory allowance.
BOOT = """import os, sys
if os.read(0, 1) != b'G':
    raise SystemExit(125)
os.close(0)
os.open('/dev/null', os.O_RDONLY)
os.execvp(sys.argv[1], sys.argv[1:])
"""


def wrap(args, record):
    if record.get("synthetic") is not True:
        raise PermissionError("synthetic fixture only")
    image = record["image"]
    index = args.index(image)
    if not args[index + 1:]:
        raise ValueError("empty payload")
    return ["--interactive", "--tmpfs=/dev/mqueue:ro,nosuid,nodev,noexec,size=4096",
            *args[:index + 1], "/usr/local/bin/python", "-I", "-S", "-B", "-c", BOOT, *args[index + 1:]]


def check_limits(metrics, parent=None):
    quota, period = map(int, metrics["cpu.max"].split())
    if period <= 0 or quota != policy["cpus"] * period:
        raise ValueError("cpu limit")
    if int(metrics["memory.max"]) != policy["memory"] or metrics["memory.swap.max"] != "0":
        raise ValueError("memory limit")
    if int(metrics["pids.max"]) != policy["pids"] or metrics["pids.current"] != "1":
        raise ValueError("pid limit")
    from event_bounds import fields
    for name, events in (("memory.events", ("oom", "oom_kill")), ("pids.events", ("max",))):
        counts = fields(metrics[name])
        if not set(events) <= counts.keys():
            raise ValueError("missing resource counter")
        if parent is not None:
            if counts.keys() != fields(parent[name]).keys():
                raise ValueError("initial event inventory drift")
            if name == "memory.events" and not {"low","high","max"} <= counts.keys():
                raise ValueError("missing memory pressure counter")
        if any(counts.values()):
            raise ValueError("initial resource event")


def admit_process(cid, parent, record, root):
    info = json.loads(cmd("docker", "inspect", cid))[0]
    host = info["HostConfig"]
    state = info["State"]
    if (info["Id"] != cid or info["Config"]["Image"] != record["image"]
            or host["CgroupParent"] != parent or not state["Running"]
            or info["Path"] != "/usr/local/bin/python" or info["Args"][:5] != ["-I", "-S", "-B", "-c", BOOT]):
        raise RuntimeError("bootstrap identity")
    network = 'none'
    if record.get('isolated_tls_fixture') is True:
        from proxy_contract import inspect as inspect_proxy
        record['proxy_during'] = inspect_proxy(record, root, info)
        network = record['proxy_during']['name']
    elif record.get('onefile_probe') is True or 'cold_manifest' in record:
        from public_probe import snapshot
        record['proxy_during'] = snapshot(record, root, info)
        network = record['proxy_during']['name']
    record["runtime_contract"] = runtime_contract(
        info, root, stage=record["stage"], network=network, caches=record.get("cache_sources"))
    record["hierarchy"] = hierarchy()
    from mount_audit import inspect
    inspect(cid,record)
    if record.get("verify_joined_env") is True:
        from offline_snapshot import review_binds
        device = root.stat().st_dev
        record["quota_device"] = f"{os.major(device)}:{os.minor(device)}"
        if record["quota_device"] != record["expected_loop"]:
            raise ValueError("quota device changed")
        review_binds(record, info["Mounts"], root, record["cache_sources"])
    pid = state["Pid"]
    relative = f"/{parent}/docker-{cid}.scope"
    if Path(f"/proc/{pid}/cgroup").read_text().strip() != "0::" + relative:
        raise RuntimeError("bootstrap cgroup")
    leaf = Path("/sys/fs/cgroup") / relative[1:]
    inode = leaf.stat().st_ino
    record['memory_read_order'] = 'current_then_peak_v1'
    metrics = read_metrics(leaf)
    check_limits(metrics, record["parent_start"]["counters"])
    if leaf.stat().st_ino != inode or (leaf / "cgroup.procs").read_text().strip() != str(pid):
        raise RuntimeError("bootstrap changed")
    record.update(cgroup=relative, leaf_inode=inode, bootstrap_pid=pid,
                  admission_metrics=metrics, admitted_at=time.monotonic())


def before_release(leaf, record, started):
    """Recheck the bootstrap after arming. This is not a payload sample."""
    inode = record['leaf_inode']
    pid = record['bootstrap_pid']
    checkpoint = record['before_release'] = dict(
        inode=inode, pid=pid, status='checking', started=time.monotonic())
    if (type(pid) is not int or pid <= 1 or leaf.stat().st_ino != inode
            or (leaf / 'cgroup.procs').read_text().split() != [str(pid)]):
        raise RuntimeError('pre-release identity')
    row = checkpoint['sample'] = sample(leaf, inode, started)
    check_limits(row['metrics'], record['parent_start']['counters'])
    if ((leaf / 'cgroup.procs').read_text().split() != [str(pid)]
            or leaf.stat().st_ino != inode):
        raise RuntimeError('pre-release changed')
    if 'leaf_watch' in record:
        w = record['leaf_watch']
        if (w['status'] != 'armed' or w['leaf_inode'] != inode or
                w['container'] != record['container'] or w['execution_id'] != record['execution_id']
                or not record['admitted_at'] <= w['armed'] <= checkpoint['started']):
            raise RuntimeError('pre-release watch')
    checkpoint.update(status='verified', finished=time.monotonic())


def start(cid, parent, root, record, limit):
    if record.get("synthetic") is not True:
        raise PermissionError("synthetic fixture only")
    record.update(terminal_events="INCONCLUSIVE", payload_released=False)
    started = time.monotonic()
    record['monitor_started_at']=started
    # The CLI remains attached until exit. Docker logs are collected separately.
    with subprocess.Popen(["docker", "start", "-ai", cid], stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as attach:
        watch = wakeup = barrier = reaper = None
        try:
            while cmd("docker", "inspect", "-f", "{{.State.Status}}", cid) == "created":
                if attach.poll() is not None or time.monotonic() - started > 10:
                    raise RuntimeError("bootstrap startup")
                time.sleep(.01)
            if 'host_intervals' in record:
                record['host_intervals']['checks_begin']=time.monotonic()
            admit_process(cid, parent, record, root)
            leaf = Path('/sys/fs/cgroup') / record['cgroup'][1:]
            if os.environ.get('STAGE2_LEAF_WATCH') == 'synthetic' and record.get('admission_probe') is True:
                from leaf_watch import Watch
                watch = Watch(leaf, record)
                watch.start()
                from pid_signal import Wakeup
                wakeup = Wakeup(leaf, record)
                from exit_barrier import ExitBarrier
                barrier = ExitBarrier(record)
                from reap_watch import ReapWatch
                reaper = ReapWatch(leaf, record, barrier)
                reaper.start()
            before_release(leaf, record, started)
            remaining = limit - (time.monotonic() - started)
            if remaining <= 0:
                raise TimeoutError("admission expired")
            if record.get('cancel_signal'):
                raise InterruptedError('cancelled before release')
            record['release_requested_at']=time.monotonic()
            attach.stdin.write(b"G")
            attach.stdin.flush()
            record.update(payload_released=True, released_at=time.monotonic())
            rows = record['samples'] = []
            while attach.poll() is None:
                if record.get('cancel_signal'):
                    state = json.loads(cmd('docker','inspect',cid))[0]
                    if state['Id'] != cid:
                        raise RuntimeError('cancel identity mismatch')
                    record['cancel_state'] = state['State']
                    if state['State']['Running']:
                        cmd('docker','kill',cid)
                    break
                if time.monotonic() - started >= limit:
                    record['timeout'] = True
                    cmd('docker','kill',cid)
                    break
                # Both the same init process and all leaf tasks must be gone.
                # No change to the handling of a failed read or a missing sample.
                if barrier is not None and barrier.drained(record):
                    break
                try:
                    row = sample(leaf, record['leaf_inode'], started)
                except OSError as exc:
                    if exc.errno not in (errno.ENOENT, errno.ENODEV, errno.ESRCH):
                        raise
                    record.update(read_errno=exc.errno,read_failed_at=time.monotonic())
                    # Snapshot the runtime immediately. Never accept a lost live
                    # leaf solely because its command finishes later.
                    info=json.loads(cmd('docker','inspect',cid))[0]
                    if info['Id']!=cid or info['Config']['Image']!=record['image']:
                        raise RuntimeError('lost leaf identity')
                    state=record['state_at_read_loss']=info['State']
                    record['state_observed_at']=time.monotonic()
                    from docker_exit import verified
                    if not verified(state):
                        raise RuntimeError('live or ambiguous monitor loss')
                    break
                rows.append(dict(row,leaf_inode=record['leaf_inode'],space=space(root),host=space(root.parent)))
                if wakeup is None:
                    time.sleep(.02)
                else:
                    wakeup.wait(row['metrics'])
            record['elapsed'] = time.monotonic()-started
            record['monitor_status'] = 'sampled_missing_terminal' if rows else 'missing_payload_sample'
            if rows:
                record['observed_delta'] = deltas(rows)
            if hierarchy() != record['hierarchy']:
                raise RuntimeError('hierarchy changed')
            record["attach_status"] = attach.wait(timeout=5)
            info = json.loads(cmd("docker", "inspect", cid))[0]
            from docker_exit import match
            record['attached_exit']=match(info,cid,record)
            record['exit_observed_at']=time.monotonic()
            if not rows:
                raise RuntimeError('missing payload samples')
        finally:
            try:
                if attach.poll() is None:
                    attach.kill()
                    attach.wait()
            finally:
                with ExitStack() as cleanup:
                    if watch is not None:
                        cleanup.callback(watch.finish)
                    if wakeup is not None:
                        cleanup.callback(wakeup.close)
                    if barrier is not None:
                        cleanup.callback(barrier.close)
                    if reaper is not None:
                        cleanup.callback(reaper.finish)
