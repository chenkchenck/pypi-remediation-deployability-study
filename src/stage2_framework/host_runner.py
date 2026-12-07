"""Host container/gVisor SandboxRunner adapter for Stage 2.1 real execution.

Supports `rootless_gvisor` (`--runtime=runsc`) and `ephemeral_vm_docker` (for ephemeral cloud VMs
such as GitHub Actions runners where outer VM provides hardware isolation).
Never mounts docker.sock and never mounts /tmp with noexec.
Binds every Layer B / Layer C stage to the exact Layer A artifact path and SHA-256,
creates an exclusive per-execution audit log (`executions/<execution_id>.jsonl`),
clears any stale crashed active_context.json before starting, and reads pip's
dependency-resolution report from an independent host-mounted file channel.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .proxy_audit import (
    clear_active_context,
    clear_stale_active_context,
    create_execution_audit_log,
    make_execution_context,
    new_execution_id,
    read_proxy_audit_for_execution,
    write_active_context,
)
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
    """Subprocess-backed container runner with per-cell persistent site mount and execution-scoped audit isolation."""

    def __init__(
        self,
        container_cli: str,
        target_cache_dir: Path,
        offline_cache_dir: Path,
        site_base_dir: Path | None = None,
        image_ref_map: dict[str, str] | None = None,
        exec_fn: Callable[[list[str], int], subprocess.CompletedProcess[str]] | None = None,
        proxy_audit_log: Path | None = None,
        run_id: str = "",
        proxy_context_file: Path | None = None,
        report_base_dir: Path | None = None,
        proxy_audit_dir: Path | None = None,
        execution_id_factory: Callable[[], str] | None = None,
    ):
        self.container_cli = container_cli
        self.target_cache_dir = target_cache_dir.resolve()
        self.offline_cache_dir = offline_cache_dir.resolve()
        self.site_base_dir = (site_base_dir or (self.target_cache_dir.parent / "site_mounts")).resolve()
        self.report_base_dir = (report_base_dir or (self.target_cache_dir.parent / "pip_reports")).resolve()
        self.image_ref_map = image_ref_map or {}
        self.exec_fn = exec_fn or _default_exec

        # Execution-scoped audit directory layout (Option A):
        # <proxy_audit_dir>/executions/<execution_id>.jsonl
        # <proxy_audit_dir>/unassociated_events.jsonl
        # <proxy_audit_dir>/active_context.json
        if proxy_audit_dir is not None:
            self.proxy_audit_dir: Path | None = Path(proxy_audit_dir).resolve()
        elif proxy_audit_log is not None:
            self.proxy_audit_dir = Path(proxy_audit_log).resolve().parent
        else:
            self.proxy_audit_dir = None

        self.proxy_audit_log = Path(proxy_audit_log).resolve() if proxy_audit_log else None
        if proxy_context_file is not None:
            self.proxy_context_file: Path | None = Path(proxy_context_file).resolve()
        elif self.proxy_audit_dir is not None:
            self.proxy_context_file = self.proxy_audit_dir / "active_context.json"
        else:
            self.proxy_context_file = None

        self.unassociated_log_path: Path | None = (
            self.proxy_audit_dir / "unassociated_events.jsonl"
            if self.proxy_audit_dir is not None
            else None
        )
        self.run_id = str(run_id or "").strip() or "stage2_host_run"
        self.execution_id_factory = execution_id_factory or new_execution_id

    def _cell_site_dir(self, target: dict[str, Any], cfg: SandboxConfig) -> Path:
        tid = str(target.get("target_id") or target["canonical_name"])
        d = self.site_base_dir / f"{tid}_py{cfg.python_version}"
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o777)
        return d

    def _execution_report_dir(self, target: dict[str, Any], cfg: SandboxConfig, execution_id: str) -> Path:
        tid = str(target.get("target_id") or target["canonical_name"])
        d = self.report_base_dir / f"{tid}_py{cfg.python_version}_{execution_id}"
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
        report_dir: Path | None = None,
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
        report_dir_str = str(report_dir) if report_dir is not None else None
        base_args = (
            build_layer_c_replay_args(
                cfg,
                str(self.offline_cache_dir),
                site_dir=site_dir,
                site_read_only=site_ro,
                target_cache_dir=str(self.target_cache_dir),
                report_dir=report_dir_str,
            )
            if offline_mode
            else build_layer_b_container_args(
                cfg,
                str(self.target_cache_dir),
                site_dir=site_dir,
                report_dir=report_dir_str,
            )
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
                "--no-cache-dir", "--report", "/mnt/stage2_report/pip_report.json",
                artifact_container_path,
            ]
        elif stage == "dependency_acquisition":
            inner = [
                "python", "-m", "pip", "download", "--no-cache-dir",
                "-d", "/tmp/deps", artifact_container_path,
            ]
        elif stage == "build_and_installation":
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

    def _collect_proxy_audit(
        self,
        exec_log_path: Path | None,
        target: dict[str, Any],
        cfg: SandboxConfig,
        stage: str,
        execution_id: str,
        window_start: str,
        window_end: str,
        offline_mode: bool,
    ) -> tuple[tuple[str, ...], str, bool, str]:
        """Read this execution's isolated proxy audit log and check unassociated denials in window."""
        if offline_mode or not cfg.proxy_url:
            return (), "not_applicable", False, ""
        target_id = str(target.get("target_id") or target.get("canonical_name") or "")
        ctx = make_execution_context(
            run_id=self.run_id,
            target_id=target_id,
            python_version=cfg.python_version,
            stage=stage,
            execution_id=execution_id,
            window_start_utc=window_start,
            window_end_utc=window_end,
        )
        audit = read_proxy_audit_for_execution(
            exec_log_path,
            ctx,
            unassociated_log_path=self.unassociated_log_path,
        )
        if audit.is_integrity_error:
            reason = (
                f"Proxy audit integrity error ({audit.status}) during {stage}: "
                f"malformed={audit.lines_skipped_malformed}, "
                f"truncated={audit.truncated_final_line}, "
                f"missing_identity={audit.missing_identity_events}, "
                f"identity_mismatch={audit.identity_mismatch_events}, "
                f"unassociated_in_window={audit.unassociated_denials_in_window}"
            )
            return audit.network_denied_summaries, audit.status, True, reason
        return audit.network_denied_summaries, audit.status, False, ""

    def _parse_pip_report_file(
        self,
        report_file: Path,
    ) -> tuple[list[dict[str, str]], str, bool, str]:
        """Parse host-mounted pip_report.json independently of stdout/stderr."""
        if not report_file.exists():
            return [], "missing", True, "Independent pip report file missing after exit_code=0"
        try:
            raw_text = report_file.read_text(encoding="utf-8")
        except OSError as exc:
            return [], "unreadable", True, f"Failed reading pip report file: {exc}"
        if not raw_text.strip():
            return [], "empty", True, "Independent pip report file is empty after exit_code=0"
        try:
            report = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return [], "malformed", True, f"Malformed pip report JSON: {exc}"
        if not isinstance(report, dict) or not isinstance(report.get("install", []), list):
            return [], "malformed", True, "pip report must be a JSON object with an install array"

        resolved_deps: list[dict[str, str]] = []
        for item in report.get("install", []):
            if not isinstance(item, dict):
                return [], "malformed", True, "pip report install entry is not a JSON object"
            dl = item.get("download_info", {})
            if not isinstance(dl, dict):
                return [], "malformed", True, "pip report download_info is not a JSON object"
            url = str(dl.get("url", ""))
            if url.startswith("file:///mnt/cache/"):
                continue
            meta = item.get("metadata", {})
            arch = dl.get("archive_info", {})
            hashes = arch.get("hashes", {}) if isinstance(arch, dict) else {}
            resolved_deps.append({
                "name": str(meta.get("name", "")) if isinstance(meta, dict) else "",
                "version": str(meta.get("version", "")) if isinstance(meta, dict) else "",
                "url": url,
                "filename": Path(urlsplit(url).path).name,
                "sha256": str(hashes.get("sha256", "")).lower() if isinstance(hashes, dict) else "",
                "kind": "runtime",
            })
        return resolved_deps, "ok", False, ""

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

        execution_id = str(self.execution_id_factory() or "").strip()
        target_id = str(target.get("target_id") or target.get("canonical_name") or "")
        report_dir = (
            self._execution_report_dir(target, cfg, execution_id)
            if stage == "dependency_resolution"
            else None
        )

        # Layer B execution-scoped audit setup
        layer_b_active = (not offline_mode) and bool(cfg.proxy_url)
        exec_log_path: Path | None = None
        if layer_b_active and self.proxy_audit_dir is not None:
            if self.proxy_context_file is not None:
                # Fail-closed recovery from any prior crashed/SIGKILLed execution (P2-C)
                clear_stale_active_context(self.proxy_context_file)
            try:
                exec_log_path = create_execution_audit_log(self.proxy_audit_dir, execution_id)
            except ValueError as exc:
                if report_dir is not None:
                    shutil.rmtree(report_dir, ignore_errors=True)
                return SandboxStepResult(
                    success=False,
                    exit_code=70,
                    stderr=str(exc),
                    measurement_tool_error=True,
                    measurement_tool_error_reason=str(exc),
                    audit_status="duplicate_execution_id",
                    execution_id=execution_id,
                )

        cmd = self._build_stage_command(stage, target, cfg, offline_mode, report_dir=report_dir)
        window_start = datetime.now(timezone.utc).isoformat()
        ctx = make_execution_context(
            run_id=self.run_id,
            target_id=target_id,
            python_version=cfg.python_version,
            stage=stage,
            execution_id=execution_id,
            window_start_utc=window_start,
        )

        publish_context = layer_b_active and (self.proxy_context_file is not None)
        try:
            if publish_context and self.proxy_context_file is not None:
                write_active_context(self.proxy_context_file, ctx)
            try:
                proc = self.exec_fn(cmd, cfg.timeout_sec)
            except subprocess.TimeoutExpired as exc:
                window_end = datetime.now(timezone.utc).isoformat()
                denied, audit_status, audit_err, audit_reason = self._collect_proxy_audit(
                    exec_log_path, target, cfg, stage, execution_id, window_start, window_end, offline_mode
                )
                return SandboxStepResult(
                    success=False,
                    exit_code=124,
                    stdout=exc.stdout or "" if isinstance(exc.stdout, str) else "",
                    stderr=f"Timed out after {cfg.timeout_sec}s",
                    timed_out=True,
                    network_denied_events=denied,
                    measurement_tool_error=audit_err,
                    measurement_tool_error_reason=audit_reason,
                    audit_status=audit_status,
                    execution_id=execution_id,
                )
            except OSError as exc:
                window_end = datetime.now(timezone.utc).isoformat()
                denied, audit_status, audit_err, audit_reason = self._collect_proxy_audit(
                    exec_log_path, target, cfg, stage, execution_id, window_start, window_end, offline_mode
                )
                return SandboxStepResult(
                    success=False,
                    exit_code=127,
                    stderr=f"Sandbox runtime error: {exc}",
                    network_denied_events=denied,
                    infra_signal=f"Sandbox runtime error: {exc}",
                    measurement_tool_error=audit_err,
                    measurement_tool_error_reason=audit_reason,
                    audit_status=audit_status,
                    execution_id=execution_id,
                )
            window_end = datetime.now(timezone.utc).isoformat()

            exit_code = proc.returncode if proc.returncode >= 0 else 128 + (-proc.returncode)
            oom = exit_code in {137, 247}
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            resolved_deps: list[dict[str, str]] = []
            report_parse_status = "not_applicable"
            report_tool_err = False
            report_tool_reason = ""

            if stage == "dependency_resolution":
                if exit_code == 0 and report_dir is not None:
                    resolved_deps, report_parse_status, report_tool_err, report_tool_reason = (
                        self._parse_pip_report_file(report_dir / "pip_report.json")
                    )
                else:
                    report_parse_status = "not_expected_on_nonzero_exit"

            denied, audit_status, audit_err, audit_reason = self._collect_proxy_audit(
                exec_log_path, target, cfg, stage, execution_id, window_start, window_end, offline_mode
            )

            tool_err = audit_err or report_tool_err
            tool_reason = "; ".join(x for x in (audit_reason, report_tool_reason) if x)
            success = (exit_code == 0) and (not tool_err)

            return SandboxStepResult(
                success=success,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                oom_killed=oom,
                network_denied_events=denied,
                resolved_dependencies=resolved_deps,
                measurement_tool_error=tool_err,
                measurement_tool_error_reason=tool_reason,
                audit_status=audit_status,
                report_parse_status=report_parse_status,
                execution_id=execution_id,
            )
        finally:
            if publish_context and self.proxy_context_file is not None:
                clear_active_context(self.proxy_context_file)
            if report_dir is not None:
                shutil.rmtree(report_dir, ignore_errors=True)
