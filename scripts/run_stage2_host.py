#!/usr/bin/env python3
"""Host orchestrator for Stage 2.1 (pilot / full 383 / yanked Exact-Pin).

Enforces:
- B1: Layer B runs inside an isolated `--internal` container network with `--dns=127.0.0.1`
  and a dual-homed `stage2-proxy` sidecar container, verified by an adversarial pre-flight
  network isolation check before any untrusted package code executes.
- B2: Every (target, python_version) cell deterministically selects one artifact, verifies its
  SHA-256 in Layer A, and binds Layer B/C execution to that exact file path and digest.
- B3: Pilot mode strictly validates exactly 12 unique target_ids from a valid pilot selection
  manifest before launching any Docker container.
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


def validate_pilot_selection_rows(
    rows: list[dict[str, str]],
    pilot_audit_json: Path | None = None,
) -> None:
    """Enforce P2-1 guardrail: --mode pilot must receive exactly 12 unique selected targets."""
    if len(rows) != 12:
        raise ValueError(f"--mode pilot requires exactly 12 target rows, got {len(rows)}")
    target_ids = [str(r.get("target_id") or "").strip() for r in rows]
    if any(not tid for tid in target_ids):
        raise ValueError("--mode pilot found row with empty target_id")
    if len(set(target_ids)) != 12:
        raise ValueError("--mode pilot requires 12 unique target_id values")

    required_pilot_cols = ("selection_order", "sampling_cell", "size_tier", "stable_hash")
    for idx, r in enumerate(rows, 1):
        for col in required_pilot_cols:
            if not str(r.get(col) or "").strip():
                raise ValueError(
                    f"--mode pilot row {idx} ({r.get('target_id')}) missing required pilot selection column {col!r}"
                )

    if pilot_audit_json is not None and pilot_audit_json.exists():
        audit = json.loads(pilot_audit_json.read_text(encoding="utf-8"))
        audit_ids = [str(x.get("target_id") or "").strip() for x in audit.get("selected_targets", [])]
        if len(audit_ids) != 12 or set(audit_ids) != set(target_ids):
            raise ValueError(
                f"--mode pilot targets do not match pilot audit manifest {pilot_audit_json}"
            )


def _load_completed_cells(results_jsonl: Path) -> set[tuple[str, str]]:
    """Load complete terminal records; safely discard only a truncated final line."""
    if not results_jsonl.exists():
        return set()
    raw = results_jsonl.read_bytes()
    lines = raw.splitlines(keepends=True)
    valid_records = []
    valid_end = 0
    for idx, line in enumerate(lines):
        if not line.strip():
            valid_end += len(line)
            continue
        try:
            rec = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            is_last = idx == len(lines) - 1
            if is_last and not line.endswith((b"\n", b"\r")):
                with results_jsonl.open("r+b") as f:
                    f.truncate(valid_end)
                break
            raise ValueError(f"Corrupt non-final JSONL record at line {idx + 1}: {exc}") from exc
        valid_records.append(rec)
        valid_end += len(line)
    completed = set()
    for rec in valid_records:
        ss = rec.get("stage_status") or {}
        terminal = rec.get("overall_status") == "installed_verified" or (
            rec.get("overall_status") == "failed" and rec.get("failure_category") not in {"infrastructure_error", "measurement_tool_error"}
        )
        if terminal and rec.get("target_id") and rec.get("python_version") and set(ss) == set(__import__("stage2_framework.pipeline", fromlist=["STAGES"]).STAGES):
            completed.add((str(rec["target_id"]), str(rec["python_version"])))
    return completed


def _preflight_failure_record(target: dict, py: str, cfg: SandboxConfig, stage: str, rationale: str, category: str) -> dict:
    from stage2_framework.pipeline import STAGES, STAGE_INDEX
    states = {name: "not_started" for name in STAGES}
    states[stage] = "failed"
    for later in STAGES[STAGE_INDEX[stage] + 1:-1]:
        states[later] = "not_applicable"
    states["evidence_archival"] = "passed"
    return {
        "target_id": target["target_id"], "canonical_name": target.get("canonical_name", ""),
        "canonical_version": target.get("canonical_version", ""),
        "artifact_group": target.get("artifact_group", ""),
        "sampling_cell": target.get("sampling_cell", ""), "size_tier": target.get("size_tier", ""),
        "design_weight": float(target.get("design_weight") or 0),
        "python_version": py, "os": cfg.os_name, "architecture": cfg.arch,
        "image_digest": cfg.image_digest, "artifact_filename": "", "artifact_sha256": "",
        "sandbox_backend": cfg.backend, "stage_status": states, "overall_status": "failed",
        "failure_stage": stage, "failure_category": category, "failure_rationale": rationale,
        "start_time": "", "end_time": "", "dependency_manifest": [],
        "evidence_manifest": {"stage_logs": {}, "network_denied_events": [],
            "layer_c_replay_verified": False, "artifact_sha256_verified_before_install": False,
            "dynamic_build_dependencies_status": "not_independently_captured",
            "dependency_evidence_scope": "pip_install_report_runtime_dependencies_only"},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets-csv", type=Path, required=True, help="Pilot CSV or p2_target_results.csv")
    ap.add_argument("--pilot-audit-json", type=Path, default=None, help="Optional stage2_1_pilot_audit.json for pilot validation")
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
        pilot_audit = args.pilot_audit_json or (args.targets_csv.parent / "stage2_1_pilot_audit.json")
        try:
            validate_pilot_selection_rows(rows, pilot_audit_json=pilot_audit)
        except ValueError as exc:
            raise SystemExit(f"Pilot input validation failed: {exc}") from exc
        selected = rows
    else:
        allowed_statuses = {"usable"}
        if args.include_yanked_exact_pin:
            allowed_statuses.add("yanked_release")
        selected = [r for r in rows if r.get("usability_status", "").strip() in allowed_statuses]

    if args.shard_count > 1:
        selected = [r for idx, r in enumerate(selected) if idx % args.shard_count == args.shard_index]

    args.work_dir = args.work_dir.resolve()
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
    proxy_context_file = audit_dir / "active_context.json"

    completed = _load_completed_cells(results_jsonl)

    # Layer A: deterministic artifact selection & pure-HTTP SHA-256-verified download per (target, python)
    dl_records = []
    downloaded_by_cell: dict[tuple[str, str], tuple[str, str, str] | dict[str, str]] = {}
    for r in selected:
        allow_yanked = args.include_yanked_exact_pin and r.get("usability_status", "").strip() == "yanked_release"
        for py in pythons:
            cell_key = (r["target_id"], py)
            try:
                spec, sel_rule = select_deterministic_artifact(
                    r.get("files", "[]"),
                    python_version=py,
                    allow_yanked=allow_yanked,
                )
            except Exception as exc:
                downloaded_by_cell[cell_key] = {"error_stage": "artifact_acquisition", "error": f"Artifact selection failed: {type(exc).__name__}: {exc}", "error_category": "artifact_unavailable"}
                continue
            dest = layer_a_dir / spec.filename
            if dest.exists():
                sha = hashlib.sha256(dest.read_bytes()).hexdigest().lower()
                if sha == spec.expected_sha256.lower():
                    downloaded_by_cell[cell_key] = (spec.filename, sha, sel_rule)
                    continue
            try:
                rec = download_artifact_atomic(spec, layer_a_dir)
                dl_records.append(rec)
                downloaded_by_cell[cell_key] = (spec.filename, rec["actual_sha256"], sel_rule)
            except Exception as exc:
                downloaded_by_cell[cell_key] = {"error_stage": "artifact_acquisition", "error": f"Artifact download failed: {type(exc).__name__}: {exc}", "error_category": "infrastructure_error"}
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
                "--audit-dir", "/audit",
                "--context-file", "/audit/active_context.json",
                "--host", "0.0.0.0",
                "--port", "18080",
            ],
            check=True,
        )
        subprocess.run([args.container_cli, "network", "connect", net_name if False else internal_net, proxy_container], check=True)
        proxy_ip = subprocess.check_output(
            [
                args.container_cli, "inspect",
                "-f", f"{{{{(index .NetworkSettings.Networks \"{internal_net}\").IPAddress}}}}",
                proxy_container,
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
            context_file=proxy_context_file,
            audit_dir=audit_dir,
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
            proxy_audit_log=proxy_log,
            proxy_context_file=proxy_context_file,
            proxy_audit_dir=audit_dir,
            run_id=str(uuid.uuid4()),
        )

        with results_jsonl.open("a", encoding="utf-8") as out_f:
            for r in selected:
                for py in pythons:
                    if (r["target_id"], py) in completed:
                        continue
                    cell_key = (r["target_id"], py)
                    cell_value = downloaded_by_cell.get(cell_key)
                    cfg = SandboxConfig(
                        backend=args.sandbox_backend,
                        image_digest=digests[py],
                        python_version=py,
                        proxy_url=proxy_url,
                        internal_network_name=internal_net,
                    )
                    if isinstance(cell_value, dict) and cell_value.get("error_stage"):
                        res = _preflight_failure_record(r, py, cfg, cell_value["error_stage"], cell_value["error"], cell_value["error_category"])
                    else:
                        fname, fsha, sel_rule = cell_value or ("", "", "")
                        target_cell = {**r, "_artifact_selection_rule": sel_rule}
                        offline_map = (
                            {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in offline_dir.iterdir() if p.is_file()}
                            if offline_dir.exists() else {}
                        )
                        try:
                            res = run_target_in_environment(
                                target=target_cell, cfg=cfg, runner=runner,
                                artifact_filename=fname, artifact_sha256=fsha,
                                offline_cache_files=offline_map, verify_layer_c_replay=True,
                                offline_cache_dir=offline_dir,
                            )
                        except Exception as exc:
                            res = _preflight_failure_record(
                                r, py, cfg, "metadata_verification",
                                f"Unhandled cell-level runner exception: {type(exc).__name__}: {exc}",
                                "infrastructure_error",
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
