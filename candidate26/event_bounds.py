"""Bound hierarchical cgroup v2 event counts. Never manufacture final leaf samples."""
from runtime26 import deltas

EVENTS = (("memory.events", "oom"), ("memory.events", "oom_kill"), ("pids.events", "max"))


def count(metrics, file, name):
    pairs = [line.split() for line in metrics[file].splitlines()]
    values = dict(pairs)
    if len(values) != len(pairs) or int(values[name]) < 0:
        raise ValueError("kernel counters")
    return int(values[name])


def bounds(record):
    first, last = record["anchor_before"], record["anchor_after"]
    pre, post = record["parent_start"], record["parent_end"]
    children = ["docker-" + record["anchor"] + ".scope"]
    if not (first["t"] <= pre["t"] < record["admitted_at"] <= record["released_at"]
            < post["t"] <= last["t"]):
        raise ValueError("time coverage")
    if (pre["inode"] != post["inode"] or first["inode"] != last["inode"]
            or len({first["inode"], pre["inode"], record["leaf_inode"]}) != 3
            or pre["children"] != children or post["children"] != children
            or first["children"] or last["children"]):
        raise ValueError("group identity")
    if not all(record[k] is True for k in ("removed", "anchor_removed", "cleanup", "payload_released")):
        raise ValueError("incomplete cleanup")
    if record["cgroup"] != "/" + record["parent"] + "/docker-" + record["container"] + ".scope":
        raise ValueError("leaf identity")
    rows = [{"metrics":record["admission_metrics"]}, *record["samples"]]
    deltas(rows)
    result = {}
    for file, name in EVENTS:
        if count(first["counters"],file,name) != count(last["counters"],file,name):
            raise ValueError("anchor event")
        upper = count(post["counters"],file,name) - count(pre["counters"],file,name)
        lower = count(rows[-1]["metrics"],file,name)
        if upper < lower or upper != record["parent_delta"][name]:
            raise ValueError("counter conflict")
        result[name] = {"leaf_last":lower, "parent_increment":upper}
    return {"counts":result,"leaf_terminal":"INCONCLUSIVE",
            "assumption":"parent includes descendant events for each controller"}


if __name__ == "__main__":
    import json,sys,zipfile
    # Only run after the separate archive identity and digest checks.
    with zipfile.ZipFile(sys.argv[1]) as archive:
        print(json.dumps({name:bounds(json.loads(archive.read(name)))
                          for name in archive.namelist()}, indent=2))
