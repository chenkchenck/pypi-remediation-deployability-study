"""Sandbox runner contracts, Layer B/C isolation specs, and MockSandboxRunner.

NOTE: Plain Docker / ephemeral_vm_docker must NEVER be labelled as MicroVM/gVisor isolation.
When Layer B proxy_url is configured for container backends, an isolated `--internal`
network (`internal_network_name`) is MANDATORY so untrusted build/install hooks cannot
bypass proxy environment variables via direct sockets or metadata endpoints.
/tmp is NOT mounted with noexec so legitimate C/Rust/Autotools builds are not broken.
"""
from __future__ import annotations

import urllib.parse
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

ALLOWED_BACKENDS = {"firecracker_microvm", "rootless_gvisor", "ephemeral_vm_docker", "mock_sandbox"}


@dataclass(frozen=True)
class SandboxConfig:
    backend: str
    image_digest: str
    python_version: str
    os_name: str = "linux"
    arch: str = "amd64"
    cpus: float = 2.0
    memory_mb: int = 2048
    pids_limit: int = 128
    timeout_sec: int = 180
    read_only_root: bool = True
    tmp_noexec: bool = False  # Must remain False to avoid false build_failure on legitimate compilers
    mount_docker_sock: bool = False
    allow_arbitrary_egress: bool = False
    allow_private_network: bool = False
    proxy_url: str | None = None
    internal_network_name: str | None = None

    def validate(self) -> None:
        if self.backend not in ALLOWED_BACKENDS:
            raise ValueError(f"Unsupported sandbox backend: {self.backend!r}")
        if not self.image_digest.startswith("sha256:") or len(self.image_digest) < 15:
            raise ValueError(f"OCI image_digest must be pinned by sha256 digest, got {self.image_digest!r}")
        if self.mount_docker_sock:
            raise ValueError("Mounting host docker.sock is strictly prohibited")
        if self.allow_arbitrary_egress or self.allow_private_network:
            raise ValueError("Arbitrary egress and private network access are strictly prohibited")
        if self.tmp_noexec:
            raise ValueError("Mounting /tmp with noexec breaks legitimate sdist compilation and is prohibited")
        if self.proxy_url and self.backend in {"ephemeral_vm_docker", "rootless_gvisor"}:
            if not self.internal_network_name or not self.internal_network_name.strip():
                raise ValueError(
                    "Layer B proxy mode requires an isolated --internal network "
                    "(internal_network_name) to enforce network-layer egress blocking"
                )


def _common_hardened_args(cfg: SandboxConfig) -> list[str]:
    args: list[str] = []
    if cfg.backend == "rootless_gvisor":
        args.append("--runtime=runsc")
    args.extend(
        [
            "--user=65534:65534",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--cpus={cfg.cpus}",
            f"--memory={cfg.memory_mb}m",
            f"--pids-limit={cfg.pids_limit}",
            "--read-only",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=1024m",
            "--env=HOME=/tmp",
            "--env=TMPDIR=/tmp",
        ]
    )
    return args


def build_layer_b_container_args(
    cfg: SandboxConfig,
    cache_dir: str,
    site_dir: str | None = None,
    report_dir: str | None = None,
) -> list[str]:
    """Build hardened CLI arguments for Rootless+gVisor or ephemeral_vm_docker Layer B execution.

    When proxy_url is set, attaches the container ONLY to `cfg.internal_network_name`
    (an `--internal` bridge with zero external routing) and sets `--dns=127.0.0.1`
    to disable external DNS exfiltration.
    """
    cfg.validate()
    if cfg.backend == "firecracker_microvm":
        raise ValueError("Use MicroVM launcher for firecracker_microvm backend")
    args = _common_hardened_args(cfg)
    args.append(f"--volume={cache_dir}:/mnt/cache:ro")
    if site_dir:
        args.append(f"--volume={site_dir}:/mnt/site:rw")
    if report_dir:
        args.append(f"--volume={report_dir}:/mnt/stage2_report:rw")
    if cfg.proxy_url:
        parsed = urllib.parse.urlsplit(cfg.proxy_url)
        proxy_host = parsed.hostname or "127.0.0.1"
        proxy_origin = f"{parsed.scheme}://{parsed.netloc}"
        args.extend(
            [
                f"--network={cfg.internal_network_name}",
                "--dns=127.0.0.1",
                f"--env=PIP_INDEX_URL={cfg.proxy_url}",
                f"--env=PIP_TRUSTED_HOST={proxy_host}",
                f"--env=HTTP_PROXY={proxy_origin}",
                f"--env=HTTPS_PROXY={proxy_origin}",
                f"--env=NO_PROXY={proxy_host},127.0.0.1,localhost",
            ]
        )
    else:
        args.append("--network=none")
    return args


def build_layer_c_replay_args(
    cfg: SandboxConfig,
    offline_cache_dir: str,
    site_dir: str | None = None,
    site_read_only: bool = False,
    target_cache_dir: str | None = None,
    report_dir: str | None = None,
) -> list[str]:
    """Build strictly offline (--network=none) CLI arguments for Layer C replay."""
    cfg.validate()
    args = ["--network=none", *_common_hardened_args(cfg)]
    args.append(f"--volume={offline_cache_dir}:/mnt/offline_cache:ro")
    if target_cache_dir:
        args.append(f"--volume={target_cache_dir}:/mnt/cache:ro")
    if site_dir:
        mode = "ro" if site_read_only else "rw"
        args.append(f"--volume={site_dir}:/mnt/site:{mode}")
    if report_dir:
        args.append(f"--volume={report_dir}:/mnt/stage2_report:rw")
    args.extend(
        [
            "--env=PIP_NO_INDEX=1",
            "--env=PIP_FIND_LINKS=/mnt/offline_cache",
        ]
    )
    return args


@dataclass
class SandboxStepResult:
    success: bool
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    oom_killed: bool = False
    network_denied_events: tuple[str, ...] = ()
    resolved_dependencies: list[dict[str, str]] = field(default_factory=list)
    dynamic_build_dependencies: list[dict[str, str]] = field(default_factory=list)
    measurement_tool_error: bool = False
    measurement_tool_error_reason: str = ""
    infra_signal: str = ""
    audit_status: str = "not_applicable"
    report_parse_status: str = "not_applicable"
    execution_id: str = ""


class SandboxRunner(ABC):
    """Abstract interface for isolated Layer B/C execution backends."""

    @abstractmethod
    def run_stage(
        self,
        stage: str,
        target: dict[str, Any],
        cfg: SandboxConfig,
        offline_mode: bool = False,
    ) -> SandboxStepResult:
        """Execute one stage in an isolated environment."""


class MockSandboxRunner(SandboxRunner):
    """Deterministic in-memory mock runner for offline unit & pipeline testing.

    Never claims real package installation; used strictly for infrastructure verification.
    """

    def __init__(self, behavior_by_key: dict[tuple[str, str, str], dict[str, SandboxStepResult]] | None = None):
        self.behavior_by_key = behavior_by_key or {}
        self.calls: list[tuple[str, str, str, bool]] = []

    def run_stage(
        self,
        stage: str,
        target: dict[str, Any],
        cfg: SandboxConfig,
        offline_mode: bool = False,
    ) -> SandboxStepResult:
        cfg.validate()
        key = (target["canonical_name"], target["canonical_version"], cfg.python_version)
        self.calls.append((stage, f"{key[0]}=={key[1]}", cfg.python_version, offline_mode))
        stage_map = self.behavior_by_key.get(key, {})
        if stage in stage_map:
            return stage_map[stage]
        if stage == "dependency_resolution":
            return SandboxStepResult(
                success=True,
                exit_code=0,
                stdout="mock resolved",
                resolved_dependencies=[
                    {
                        "name": "mock-dep",
                        "version": "1.0.0",
                        "url": "https://files.pythonhosted.org/mock_dep-1.0.0-py3-none-any.whl",
                        "sha256": "a" * 64,
                        "kind": "runtime",
                    }
                ],
            )
        return SandboxStepResult(success=True, exit_code=0, stdout=f"mock {stage} ok")
