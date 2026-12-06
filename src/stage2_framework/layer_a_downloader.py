"""Layer A: Pure HTTP artifact downloader with SHA-256 verification and atomic replacement.

Strictly prohibits invoking pip, unpacking archives, or executing any third-party Python code.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


class LayerADownloadError(RuntimeError):
    """Raised when Layer A download or SHA-256 verification fails."""


@dataclass(frozen=True)
class ArtifactSpec:
    filename: str
    url: str
    expected_sha256: str
    packagetype: str
    size_bytes: int | None = None
    yanked: bool = False


def parse_non_yanked_artifacts(files_json: str, allow_yanked: bool = False) -> list[ArtifactSpec]:
    """Extract artifact specs from P2 `files` JSON metadata."""
    try:
        items = json.loads(files_json)
    except json.JSONDecodeError as exc:
        raise LayerADownloadError(f"Invalid files JSON: {exc}") from exc
    if not isinstance(items, list):
        raise LayerADownloadError("files JSON must be a list")

    specs: list[ArtifactSpec] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        is_yanked = bool(item.get("yanked", False))
        if is_yanked and not allow_yanked:
            continue
        url = (item.get("url") or "").strip()
        filename = (item.get("filename") or "").strip() or url.rsplit("/", 1)[-1]
        digests = item.get("digests") if isinstance(item.get("digests"), dict) else {}
        sha = (digests.get("sha256") or item.get("sha256") or "").strip().lower()
        if not url or not filename or len(sha) != 64:
            continue
        specs.append(
            ArtifactSpec(
                filename=filename,
                url=url,
                expected_sha256=sha,
                packagetype=(item.get("packagetype") or "").strip(),
                size_bytes=int(item["size"]) if isinstance(item.get("size"), (int, float)) else None,
                yanked=is_yanked,
            )
        )
    return specs


def _artifact_rank(spec: ArtifactSpec, python_version: str) -> tuple[int, str]:
    """Deterministic preference order for Linux amd64 + target python_version.

    Rank 0: pure-Python wheel (`py3-none-any`, `py2.py3-none-any`)
    Rank 1: Linux/universal wheel matching `cp{py_nodot}`
    Rank 2: sdist (`packagetype == 'sdist'`)
    Rank 3: any remaining wheel
    """
    fn = spec.filename.lower()
    py_nodot = python_version.replace(".", "")
    if spec.packagetype == "bdist_wheel" or fn.endswith(".whl"):
        if "py3-none-any" in fn or "py2.py3-none-any" in fn:
            return (0, spec.filename)
        if f"cp{py_nodot}-" in fn and ("manylinux" in fn or "linux_x86_64" in fn or fn.endswith("-any.whl")):
            return (1, spec.filename)
        return (3, spec.filename)
    if spec.packagetype == "sdist" or fn.endswith((".tar.gz", ".zip", ".tar.bz2")):
        return (2, spec.filename)
    return (4, spec.filename)


def select_deterministic_artifact(
    files_json: str,
    python_version: str = "3.12",
    allow_yanked: bool = False,
) -> tuple[ArtifactSpec, str]:
    """Deterministically select one experimental artifact unit for (target, python_version)."""
    specs = parse_non_yanked_artifacts(files_json, allow_yanked=allow_yanked)
    if not specs:
        raise LayerADownloadError("No valid artifact with SHA-256 found in files JSON")
    ranked = sorted(specs, key=lambda s: _artifact_rank(s, python_version))
    chosen = ranked[0]
    rank_idx = _artifact_rank(chosen, python_version)[0]
    rule = f"deterministic_rank_{rank_idx}_py{python_version}_linux_amd64"
    return chosen, rule


def _default_stream_open(url: str, timeout: float):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "pypi-remediation-stage2-layerA/0.2.3"},
        method="GET",
    )
    return urllib.request.urlopen(req, timeout=timeout)


def download_artifact_atomic(
    spec: ArtifactSpec,
    dest_dir: Path,
    timeout: float = 60.0,
    chunk_size: int = 65536,
    stream_opener: Callable[[str, float], Any] | None = None,
) -> dict[str, Any]:
    """Stream-download an artifact to a temp file, verify SHA-256, and atomically replace dest.

    If download or SHA-256 verification fails, any pre-existing file at dest_path is left untouched.
    """
    if not spec.expected_sha256 or len(spec.expected_sha256) != 64:
        raise LayerADownloadError(f"Invalid expected SHA-256 for {spec.filename}: {spec.expected_sha256!r}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / spec.filename
    opener = stream_opener or _default_stream_open
    started_utc = datetime.now(timezone.utc).isoformat()

    fd, tmp_name = tempfile.mkstemp(prefix=f".{spec.filename}.", suffix=".tmp", dir=str(dest_dir))
    tmp_path = Path(tmp_name)
    os.close(fd)

    hasher = hashlib.sha256()
    bytes_written = 0
    try:
        with opener(spec.url, timeout) as resp, tmp_path.open("wb") as out:
            while True:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                out.write(chunk)
                hasher.update(chunk)
                bytes_written += len(chunk)
        actual_sha = hasher.hexdigest()
        if actual_sha != spec.expected_sha256.lower():
            raise LayerADownloadError(
                f"SHA-256 mismatch for {spec.filename}: expected {spec.expected_sha256}, got {actual_sha}"
            )
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dest_path)
    except Exception as exc:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        if isinstance(exc, LayerADownloadError):
            raise
        raise LayerADownloadError(f"HTTP download failed for {spec.url}: {exc}") from exc

    return {
        "filename": spec.filename,
        "url": spec.url,
        "expected_sha256": spec.expected_sha256.lower(),
        "actual_sha256": actual_sha,
        "bytes_written": bytes_written,
        "dest_path": str(dest_path),
        "downloaded_utc": started_utc,
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "execution_mode": "pure_http_no_code_execution",
    }


def write_download_manifest(records: list[dict[str, Any]], manifest_path: Path) -> Path:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0",
        "layer": "Layer_A_pure_http",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "artifact_count": len(records),
        "artifacts": records,
    }
    manifest_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest_path
