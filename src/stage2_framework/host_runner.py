"""Host container/gVisor SandboxRunner adapter for Stage 2.1 real execution.

Supports `rootless_gvisor` (`--runtime=runsc`) and `ephemeral_vm_docker` (for ephemeral cloud VMs
such as GitHub Actions runners where outer VM provides hardware isolation).
Never mounts docker.sock and never mounts /tmp with noexec.
Binds every Layer B / Layer C stage to the exact Layer A artifact path and SHA-256.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from .sandbox_runner import (
    SandboxConfig,
    SandboxRunner,
    SandboxStepResult,
    build_layer_b_container_args,
    build_layer_c_replay_args,
)


def _default_exec(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class ContainerSandboxRunner(SandboxRunner):
    """Subprocess-backed container runner with per-cell persistent site mount and exact artifact binding."""

    def __init__(
        self,
        container_cli: str,
        target_cache_dir: Path,
        offline_cache_dir: Path,
        site_base_dir: Path | None = None,
        image_ref_map: dict[str, str] | None = None,
        exec_fn: Callable[[list[str], int], subprocess.CompletedProcess[str]] | None = None,
    ):
        self.container_cli = container_cli
        self.target_cache_dir = target_cache_dir
        self.offline_cache_dir = offline_cache_dir
        self.site_base_dir = site_base_dir or (target_cache_dir.parent / "site_mounts")
        self.image_ref_map = image_ref_map or {}
        self.exec_fn = exec_fn or _default_exec

    def _cell_site_dir(self, target: dict[str, Any], cfg: SandboxConfig) -> Path:
        tid = str(target.get("target_id") or target["canonical_name"])
        d = self.site_base_dir / f"{tid}_py{cfg.python_version}"
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o777)
        return d

    def _resolve_image_ref(self, cfg: SandboxConfig) -> str:
        return self.image_ref_map.get(cfg.python_version, cfg.image_digest)

    def _artifact_ref(self, target: dict[str, Any]) -> tuple[str, str]:
        fname = str(target.get("_artifact_filename") or target.get("artifact_filename") or "").strip()
        fsha = str(target.get("_artifact_sha256") or target.get("artifact_sha256") or "").strip().lower()
        return fname, fsha

    def _build_stage_command(
        self,
        stage: str,
        target: dict[str, Any],
        cfg: SandboxConfig,
        offline_mode: bool,
    ) -> list[str]:
        pkg = target["canonical_name"]
        ver = target["canonical_version"]
        fname, fsha = self._artifact_ref(target)
        if not fname or len(fsha) != 64:
            raise ValueError(
                f"Exact artifact binding required for {pkg}=={ver}: got filename={fname!r}, sha256={fsha!r}"
            )
        artifact_container_path = f"/mnt/cache/{fname}"
        site_dir = str(self._cell_site_dir(target, cfg))
        site_ro = stage == "import_smoke_test"
        base_args = (
            build_layer_c_replay_args(
                cfg,
                str(self.offline_cache_dir),
                site_dir=site_dir,
                site_read_only=site_ro,
                target_cache_dir=str(self.target_cache_dir),
            )
            if offline_mode
            else build_layer_b_container_args(cfg, str(self.target_cache_dir), site_dir=site_dir)
        )

        if stage in {"metadata_verification", "artifact_acquisition"}:
            inner = [
                "python", "-c",
                f"import pathlib; p=pathlib.Path({artifact_container_path!r}); assert p.is_file(), f'Artifact missing: {{p}}'",
            ]
        elif stage == "artifact_integrity_verification":
            inner = [
                "python", "-c",
                (
                    "import hashlib, pathlib, sys; "
                    f"p=pathlib.Path({artifact_container_path!r}); "
                    "actual=hashlib.sha256(p.read_bytes()).hexdigest().lower(); "
                    f"expected={fsha!r}; "
                    "assert actual == expected, f'SHA256 mismatch: expected={expected} actual={actual}'; "
                    "print(f'VERIFIED_ARTIFACT_SHA256={actual}')"
                ),
            ]
        elif stage == "compatibility_inspection":
            inner = [
                "python", "-m", "pip", "install", "--dry-run", "--ignore-installed",
                "--no-deps", "--no-cache-dir", artifact_container_path,
            ]
        elif stage == "dependency_resolution":
            inner = [
                "python", "-m", "pip", "install", "--dry-run", "--ignore-installed",
                "--no-cache-dir", "--report", "-", artifact_container_path,
            ]
        elif stage == "dependency_acquisition":
            inner = [
                "python", "-m", "pip", "download", "--no-cache-dir",
                "-d", "/tmp/deps", artifact_container_path,
            ]
        elif stage == "build_and_installation":
            # Verify SHA-256 of the exact Layer A artifact immediately before installing that exact file path
            inner = [
                "python", "-c",
                (
                    "import hashlib, pathlib, subprocess, sys; "
                    f"p=pathlib.Path({artifact_container_path!r}); "
                    "actual=hashlib.sha256(p.read_bytes()).hexdigest().lower(); "
                    f"expected={fsha!r}; "
                    "sys.exit(42) if actual != expected else None; "
                    "print(f'VERIFIED_ARTIFACT_SHA256={actual}', flush=True); "
                    f"print('INSTALLED_ARTIFACT_FILE=' + p.name, flush=True); "
                    "rc=subprocess.call([sys.executable, '-m', 'pip', 'install', '--no-cache-dir', "
                    "'--no-index', '--find-links=/mnt/offline_cache', '--target=/mnt/site', str(p)]); "
                    "sys.exit(rc)"
                ),
            ]
        elif stage == "import_smoke_test":
            inner = [
                "python", "-c",
                (
                    "import importlib, pathlib, sys; sys.path.insert(0, '/mnt/site'); "
                    "mods=[]; "
                    "[mods.extend([m.strip() for m in p.read_text().splitlines() if m.strip()]) "
                    "for p in pathlib.Path('/mnt/site').glob('*.dist-info/top_level.txt')]; "
                    f"mods = mods or ['{pkg.replace('-', '_')}']; "
                    "importlib.import_module(mods[0])"
                ),
            ]
        elif stage == "evidence_archival":
            inner = ["python", "-c", "print('evidence_archival_ready')"]
        else:
            raise ValueError(f"Unknown stage: {stage!r}")

        return [self.container_cli, "run", "--rm", *base_args, self._resolve_image_ref(cfg), *inner]

    def run_stage(
        self,
        stage: str,
        target: dict[str, Any],
        cfg: SandboxConfig,
        offline_mode: bool = False,
    ) -> SandboxStepResult:
        cfg.validate()
        if stage == "metadata_verification":
            site_dir = self._cell_site_dir(target, cfg)
            shutil.rmtree(site_dir, ignore_errors=True)
            site_dir.mkdir(parents=True, exist_ok=True)
            site_dir.chmod(0o777)

        cmd = self._build_stage_command(stage, target, cfg, offline_mode)
        try:
            proc = self.exec_fn(cmd, cfg.timeout_sec)
        except subprocess.TimeoutExpired as exc:
            return SandboxStepResult(
                success=False,
                exit_code=124,
                stdout=exc.stdout or "" if isinstance(exc.stdout, str) else "",
                stderr=f"Timed out after {cfg.timeout_sec}s",
                timed_out=True,
            )
        except OSError as exc:
            return SandboxStepResult(
                success=False,
                exit_code=127,
                stderr=f"Sandbox runtime error: {exc}",
            )

        oom = proc.returncode == 137
        resolved_deps: list[dict[str, str]] = []
        if proc.returncode == 0 and stage == "dependency_resolution":
            try:
                report = json.loads(proc.stdout)
                for item in report.get("install", []):
                    dl = item.get("download_info", {})
                    url = str(dl.get("url", ""))
                    if url.startswith("file:///mnt/cache/"):
                        # Target artifact itself is mounted from Layer A /mnt/cache
                        continue
                    meta = item.get("metadata", {})
                    arch = dl.get("archive_info", {})
                    hashes = arch.get("hashes", {})
                    resolved_deps.append(
                        {
                            "name": str(meta.get("name", "")),
                            "version": str(meta.get("version", "")),
                            "url": url,
                            "sha256": str(hashes.get("sha256", "")),
                            "kind": "runtime",
                        }
                    )
            except Exception:
                pass

        return SandboxStepResult(
            success=(proc.returncode == 0),
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            oom_killed=oom,
            resolved_dependencies=resolved_deps,
        )
