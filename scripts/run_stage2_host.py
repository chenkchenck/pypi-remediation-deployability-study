#!/usr/bin/env python3
"""Host orchestrator for Stage 2.1 (pilot / full 383 / yanked Exact-Pin).

Enforces:
- B1: Layer B runs inside an isolated `--internal` container network with `--dns=127.0.0.1`
  and a dual-homed `stage2-proxy` sidecar container, verified by an adversarial pre-flight
  network isolation check before any untrusted package code executes.
- B2: Every (target, python_version) cell deterministically selects one artifact, verifies its
  SHA-256 in Layer A, and binds Layer B/C execution to that exact file path and digest.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from stage2_framework.host_runner import ContainerSandboxRunner
from stage2_framework.layer_a_downloader import (
    download_artifact_atomic,
    select_deterministic_artifact,
    write_download_manifest,
)
from stage2_framework.pipeline import run_target_in_environment
from stage2_framework.sandbox_runner import SandboxConfig
from verify_layer_b_network_isolation import verify_isolation_against_proxy


def _load_image_digests(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("Image digests JSON must map python_version -> digest or repo@digest")
    digests: dict[str, str] = {}
    refs: dict[str, str] = {}
    for k, v in data.items():
        val = str(v).strip()
        refs[str(k)] = val
        digests[str(k)] = val.split("@", 1)[1] if "@sha256:" in val else val
    return digests, refs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets-csv", type=Path, required=True, help="Pilot CSV or p2_target_results.csv")
    ap.add_argument("--mode", choices=["pilot", "full"], required=True)
    ap.add_argument("--image-digests", type=Path, required=True, help="JSON mapping python version -> repo@sha256:...")
    ap.add_argument("--pythons", default="3.11,3.12,3.13")
    ap.add_argument("--include-yanked-exact-pin", action="store_true")
    ap.add_argument("--container-cli", default="docker")
    ap.add_argument("--sandbox-backend", default="ephemeral_vm_docker", choices=["rootless_gvisor", "ephemeral_vm_docker"])
    ap.add_argument("--shard-index", type=int, default=0)
    ap.add_argument("--shard-count", type=int, default=1)
    ap.add_argument("--work-dir", type=Path, required=True)
    args = ap.parse_args()

    digests, image_refs = _load_image_digests(args.image_digests)
    pythons = [p.strip() for p in args.pythons.split(",") if p.strip()]
    for py in pythons:
        if py not in digests:
            raise SystemExit(f"Missing pinned image digest for Python {py}")

    with args.targets_csv.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    if args.mode == "pilot":
        selected = rows
    else:
        allowed_statuses = {"usable"}
        if args.include_yanked_exact_pin:
            allowed_statuses.add("yanked_release")
        selected = [r for r in rows if r.get("usability_status", "").strip() in allowed_statuses]

    if args.shard_count > 1:
        selected = [r for idx, r in enumerate(selected) if idx % args.shard_count == args.shard_index]

    args.work_dir.mkdir(parents=True, exist_ok=True)
    layer_a_dir = args.work_dir / "layer_a_cache"
    layer_b_cache = args.work_dir / "layer_b_proxy_cache"
    offline_dir = layer_b_cache / "files"
    audit_dir = args.work_dir / f"proxy_audit_shard{args.shard_index}"
    layer_a_dir.mkdir(parents=True, exist_ok=True)
    layer_b_cache.mkdir(parents=True, exist_ok=True)
    audit_dir.mkdir(parents=True, exist_ok=True)
    layer_b_cache.chmod(0o777)
    audit_dir.chmod(0o777)

    results_jsonl = args.work_dir / f"stage2_results_shard{args.shard_index}.jsonl"
    proxy_log = audit_dir / "proxy_audit.jsonl"

    completed: set[tuple[str, str]] = set()
    if results_jsonl.exists():
        for line in results_jsonl.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            completed.add((rec["target_id"], rec["python_version"]))

    # Layer A: deterministic artifact selection & pure-HTTP SHA-256-verified download per (target, python)
    dl_records = []
    downloaded_by_cell: dict[tuple[str, str], tuple[str, str, str]] = {}
    for r in selected:
        allow_yanked = args.include_yanked_exact_pin and r.get("usability_status", "").strip() == "yanked_release"
        for py in pythons:
            try:
                spec, sel_rule = select_deterministic_artifact(
                    r.get("files", "[]"),
                    python_version=py,
                    allow_yanked=allow_yanked,
                )
            except Exception:
                continue
            dest = layer_a_dir / spec.filename
            if dest.exists():
                sha = hashlib.sha256(dest.read_bytes()).hexdigest().lower()
                if sha == spec.expected_sha256.lower():
                    downloaded_by_cell[(r["target_id"], py)] = (spec.filename, sha, sel_rule)
                    continue
            rec = download_artifact_atomic(spec, layer_a_dir)
            dl_records.append(rec)
            downloaded_by_cell[(r["target_id"], py)] = (spec.filename, rec["actual_sha256"], sel_rule)
    write_download_manifest(dl_records, args.work_dir / f"layer_a_manifest_shard{args.shard_index}.json")

    # Layer B: isolated --internal network + dual-homed stage2-proxy sidecar container
    src_dir = Path(__file__).resolve().parents[1] / "src"
    suffix = uuid.uuid4().hex[:8]
    internal_net = f"stage2_layerb_internal_{suffix}"
    proxy_container = f"stage2_layerb_proxy_{suffix}"
    proxy_image = image_refs[pythons[0]]

    subprocess.run(
        [args.container_cli, "network", "create", "--driver", "bridge", "--internal", internal_net],
        check=True,
    )
    executed = 0
    try:
        subprocess.run(
            [
                args.container_cli, "run", "-d", "--name", proxy_container, "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{src_dir}:/app/src:ro",
                "-v", f"{layer_b_cache}:/cache:rw",
                "-v", f"{audit_dir}:/audit:rw",
                "-e", "PYTHONPATH=/app/src",
                proxy_image,
                "python", "-m", "stage2_framework.layer_b_proxy",
                "--cache-dir", "/cache",
                "--audit-log", "/audit/proxy_audit.jsonl",
                "--host", "0.0.0.0",
                "--port", "18080",
            ],
            check=True,
        )
        subprocess.run([args.container_cli, "network", "connect", internal_net, proxy_container], check=True)
        proxy_ip = subprocess.check_output(
            [
                args.container_cli, "inspect",
                "-f", f"{{{{(index .NetworkSettings.Networks \"{internal_net}\").IPAddress}}}}",
                proxy_container, "--user", f"{os.getuid()}:{os.getgid()}",
            ],
            text=True,
        ).strip()
        time.sleep(1.0)
        proxy_url = f"http://{proxy_ip}:18080/simple/"

        # Mandatory pre-flight network isolation gate before running any untrusted package
        iso_report = verify_isolation_against_proxy(
            container_cli=args.container_cli,
            image_ref=proxy_image,
            internal_network=internal_net,
            proxy_url=proxy_url,
            audit_log_path=proxy_log,
        )
        (args.work_dir / f"network_isolation_preflight_shard{args.shard_index}.json").write_text(
            json.dumps(iso_report, indent=2) + "\n", encoding="utf-8"
        )
        if not iso_report.get("all_passed"):
            raise SystemExit(f"Layer B network isolation pre-flight check failed: {iso_report}")

        runner = ContainerSandboxRunner(
            container_cli=args.container_cli,
            target_cache_dir=layer_a_dir,
            offline_cache_dir=offline_dir,
            site_base_dir=args.work_dir / "site_mounts",
            image_ref_map=image_refs,
        )

        with results_jsonl.open("a", encoding="utf-8") as out_f:
            for r in selected:
                for py in pythons:
                    if (r["target_id"], py) in completed:
                        continue
                    fname, fsha, sel_rule = downloaded_by_cell.get((r["target_id"], py), ("", "", ""))
                    target_cell = {**r, "_artifact_selection_rule": sel_rule}
                    cfg = SandboxConfig(
                        backend=args.sandbox_backend,
                        image_digest=digests[py],
                        python_version=py,
                        proxy_url=proxy_url,
                        internal_network_name=internal_net,
                    )
                    offline_map = (
                        {
                            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in offline_dir.iterdir()
                            if p.is_file()
                        }
                        if offline_dir.exists()
                        else {}
                    )
                    res = run_target_in_environment(
                        target=target_cell,
                        cfg=cfg,
                        runner=runner,
                        artifact_filename=fname,
                        artifact_sha256=fsha,
                        offline_cache_files=offline_map,
                        verify_layer_c_replay=True,
                    )
                    out_f.write(json.dumps(res, ensure_ascii=False) + "\n")
                    out_f.flush()
                    executed += 1
    finally:
        subprocess.run([args.container_cli, "rm", "-f", proxy_container], check=False, capture_output=True)
        subprocess.run([args.container_cli, "network", "rm", internal_net], check=False, capture_output=True)

    print(json.dumps({"executed_new_cells": executed, "results_jsonl": str(results_jsonl)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

