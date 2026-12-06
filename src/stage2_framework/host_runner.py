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
from urllib.parse import urlsplit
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
        self.target_cache_dir = target_cache_dir.resolve()
        self.offline_cache_dir = offline_cache_dir.resolve()
        self.site_base_dir = (site_base_dir or (self.target_cache_dir.parent / "site_mounts")).resolve()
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
            # Raw f-string preserves backslashes in the generated remote Python source.
            import_code = rf"""
import csv, importlib, pathlib, re, sys
sys.path.insert(0, '/mnt/site')
root = pathlib.Path('/mnt/site')
canonical = {pkg!r}
def norm(value): return re.sub(r'[-_.]+', '-', value).lower()
dists = [d for d in root.glob('*.dist-info') if norm(d.name.rsplit('.dist-info', 1)[0].rsplit('-', 1)[0]) == norm(canonical)]
if not dists:
    raise SystemExit('not_applicable_pending_import_mapping: target dist-info not found')
modules = set()
source_files = set()
for dist in dists:
    top = dist / 'top_level.txt'
    if top.is_file():
        for name in (x.strip() for x in top.read_text(encoding='utf-8', errors='replace').splitlines()):
            if not name.isidentifier(): continue
            if (root / (name + '.py')).is_file() or (root / name).is_dir() or (root / (name + '.so')).is_file() or list(root.glob(name + '.*.so')) or (root / (name + '.pyd')).is_file():
                modules.add(name)
    record = dist / 'RECORD'
    if record.is_file():
        for row in csv.reader(record.open(encoding='utf-8', errors='replace', newline='')):
            if not row: continue
            path = row[0].replace('\\', '/')
            if path.startswith('../') or path.startswith('/') or '.dist-info/' in path or '.data/' in path: continue
            candidate = (root / path).resolve()
            if candidate != root.resolve() and root.resolve() not in candidate.parents: continue
            if path.endswith('.py'):
                source_files.add(candidate)
                stem = path[:-3]
                if stem.endswith('/__init__'): stem = stem[:-len('/__init__')]
                parts = [x for x in stem.split('/') if x]
                if parts and parts[0].isidentifier(): modules.add(parts[0])
            elif path.endswith('.so') or path.endswith('.pyd'):
                # Nested extensions belong to their top-level package; only a
                # root-level extension contributes a top-level module name.
                if '/' in path:
                    top_name = path.split('/', 1)[0]
                    if top_name.isidentifier(): modules.add(top_name)
                else:
                    name = path.rsplit('/', 1)[-1]
                    name = re.sub(r'\.(?:cpython|abi3|pypy)[^.]*', '', name)
                    name = re.sub(r'\.(?:so|pyd)$', '', name)
                    name = name.split('.', 1)[0]
                    if name.isidentifier(): modules.add(name)
modules = sorted(modules, key=lambda x: (x.count('.'), x))
if not modules and not source_files:
    raise SystemExit('not_applicable_pending_import_mapping: target import mapping unavailable')
# Compile every target-owned Python source without executing every nested module;
# this catches broken namespace-package submodules without triggering arbitrary
# optional-module import side effects. Then import mapped top-level modules.
for source in sorted(source_files):
    compile(source.read_text(encoding='utf-8', errors='replace'), str(source), 'exec')
for module in modules:
    importlib.import_module(module)
print('IMPORT_SMOKE_MODULES=' + ','.join(modules))
"""
            compile(import_code, "<stage2-import-smoke>", "exec")
            inner = ["python", "-c", import_code]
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
                            "filename": Path(urlsplit(url).path).name,
                            "sha256": str(hashes.get("sha256", "")).lower(),
                            "kind": "runtime",
                        }
                    )
            except Exception as exc:
                return SandboxStepResult(
                    success=False,
                    exit_code=65,
                    stdout=proc.stdout,
                    stderr=f"Could not parse pip dependency-resolution report: {type(exc).__name__}: {exc}",
                )

        return SandboxStepResult(
            success=(proc.returncode == 0),
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            oom_killed=oom,
            resolved_dependencies=resolved_deps,
        )
