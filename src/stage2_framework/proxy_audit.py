"""Trusted Layer B proxy audit log reading and execution-scoped isolation.

Architecture (v0.2.14 Option A — Per-Execution Isolated Audit Logs):
- Each stage execution receives a host-generated unique `execution_id` and its own
  exclusively created JSONL file: `executions/<execution_id>.jsonl`.
- Host-authoritative identity (`execution_id`, `run_id`, `target_id`, `python_version`,
  `stage`) is published via the host-only `active_context.json` channel (never
  mounted inside untrusted containers).
- Any proxy event arriving while `active_context.json` is inactive, missing, stale,
  or incomplete is routed strictly to `unassociated_events.jsonl` so historical or
  unattributed events can never pollute unrelated executions.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQUIRED_IDENTITY_FIELDS = (
    "execution_id",
    "run_id",
    "target_id",
    "python_version",
    "stage",
)

AUDIT_INTEGRITY_ERROR_STATUSES = frozenset(
    {
        "missing",
        "truncated_or_corrupt",
        "malformed",
        "identity_mismatch",
        "unassociated_denial",
        "duplicate_execution_id",
    }
)

_SAFE_EXEC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


@dataclass(frozen=True)
class ExecutionContext:
    """Identifies one sandbox stage execution for audit correlation."""

    run_id: str
    target_id: str
    python_version: str
    stage: str
    execution_id: str
    window_start_utc: str = ""
    window_end_utc: str = ""

    def as_dict(self) -> dict[str, str]:
        d = {
            "run_id": self.run_id,
            "target_id": self.target_id,
            "python_version": self.python_version,
            "stage": self.stage,
            "execution_id": self.execution_id,
        }
        if self.window_start_utc:
            d["window_start_utc"] = self.window_start_utc
        if self.window_end_utc:
            d["window_end_utc"] = self.window_end_utc
        return d

    def has_complete_identity(self) -> bool:
        return all(bool(str(getattr(self, k, "") or "").strip()) for k in REQUIRED_IDENTITY_FIELDS)


@dataclass(frozen=True)
class AuditReadResult:
    """Outcome of reading an execution's isolated proxy audit log."""

    matched_events: tuple[dict[str, Any], ...]
    status: str  # "ok" | "empty" | "missing" | "truncated_or_corrupt" | "malformed" | "identity_mismatch" | "unassociated_denial" | "duplicate_execution_id"
    lines_read: int
    lines_skipped_malformed: int
    truncated_final_line: bool
    missing_identity_events: int = 0
    identity_mismatch_events: int = 0
    unassociated_denials_in_window: int = 0

    @property
    def is_integrity_error(self) -> bool:
        return self.status in AUDIT_INTEGRITY_ERROR_STATUSES

    @property
    def network_denied_summaries(self) -> tuple[str, ...]:
        out: list[str] = []
        for ev in self.matched_events:
            if ev.get("action") != "network_denied":
                continue
            host = str(ev.get("host") or "")
            reason = str(ev.get("reason") or "")
            method = str(ev.get("method") or "")
            eid = str(ev.get("event_id") or "")
            exec_id = str(ev.get("execution_id") or "")
            out.append(
                f"network_denied host={host} method={method} reason={reason} "
                f"event_id={eid} execution_id={exec_id}"
            )
        return tuple(out)


def new_execution_id() -> str:
    return uuid.uuid4().hex


def is_safe_execution_id(execution_id: str) -> bool:
    return bool(_SAFE_EXEC_ID_RE.fullmatch(str(execution_id or "").strip()))


def make_execution_context(
    *,
    run_id: str,
    target_id: str,
    python_version: str,
    stage: str,
    execution_id: str | None = None,
    window_start_utc: str = "",
    window_end_utc: str = "",
) -> ExecutionContext:
    return ExecutionContext(
        run_id=str(run_id or "").strip(),
        target_id=str(target_id or "").strip(),
        python_version=str(python_version or "").strip(),
        stage=str(stage or "").strip(),
        execution_id=str(execution_id or new_execution_id()).strip(),
        window_start_utc=window_start_utc or "",
        window_end_utc=window_end_utc or "",
    )


def execution_audit_log_path(audit_dir: Path, execution_id: str) -> Path:
    if not is_safe_execution_id(execution_id):
        raise ValueError(f"Unsafe execution_id for audit log path: {execution_id!r}")
    return (audit_dir / "executions" / f"{execution_id}.jsonl").resolve()


def create_execution_audit_log(audit_dir: Path, execution_id: str) -> Path:
    """Exclusively create the per-execution JSONL file; reject duplicate execution_id."""
    log_path = execution_audit_log_path(audit_dir, execution_id)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        log_path.parent.chmod(0o777)
    except OSError:
        pass
    try:
        with log_path.open("x", encoding="utf-8"):
            pass
    except FileExistsError as exc:
        raise ValueError(f"Duplicate execution_id detected: {execution_id}") from exc
    try:
        log_path.chmod(0o666)
    except OSError:
        pass
    return log_path


def clear_stale_active_context(context_file: Path) -> dict[str, Any] | None:
    """Detect and clear any leftover active=True context from a prior crashed execution."""
    stale_info: dict[str, Any] | None = None
    if context_file.exists():
        try:
            data = json.loads(context_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("active") is True:
                stale_info = data
        except (OSError, ValueError):
            stale_info = {"corrupt_context_file": True}
    clear_active_context(context_file)
    return stale_info


def write_active_context(context_file: Path, ctx: ExecutionContext) -> None:
    """Atomically publish the active execution context to the host-only proxy channel."""
    if not is_safe_execution_id(ctx.execution_id):
        raise ValueError(f"Refusing to publish unsafe execution_id: {ctx.execution_id!r}")
    context_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {**ctx.as_dict(), "active": True}
    fd, tmp_name = tempfile.mkstemp(
        prefix=context_file.name + ".",
        suffix=".tmp",
        dir=context_file.parent,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, 0o644)
        Path(tmp_name).replace(context_file)
    finally:
        Path(tmp_name).unlink(missing_ok=True)


def clear_active_context(context_file: Path) -> None:
    """Atomically deactivate the host-only proxy execution context."""
    context_file.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=context_file.name + ".",
        suffix=".tmp",
        dir=context_file.parent,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"active": False}, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, 0o644)
        Path(tmp_name).replace(context_file)
    finally:
        Path(tmp_name).unlink(missing_ok=True)


def _parse_jsonl_lines(
    raw: bytes,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Parse JSONL conservatively.

    Returns (events, malformed_count, truncated_final_line).
    A non-terminated final line that fails to parse is treated as truncated,
    not as evidence of zero denials.
    """
    if not raw:
        return [], 0, False
    lines = raw.splitlines(keepends=True)
    events: list[dict[str, Any]] = []
    malformed = 0
    truncated = False
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        is_last = idx == len(lines) - 1
        ends_with_nl = line.endswith(b"\n") or line.endswith(b"\r")
        try:
            obj = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            if is_last and not ends_with_nl:
                truncated = True
            else:
                malformed += 1
            continue
        if not isinstance(obj, dict):
            malformed += 1
            continue
        events.append(obj)
    return events, malformed, truncated


def _parse_utc(value: str) -> datetime | None:
    if not value:
        return None
    try:
        v = value.replace("Z", "+00:00")
        return datetime.fromisoformat(v)
    except ValueError:
        return None


def event_has_complete_identity(event: dict[str, Any]) -> bool:
    """Return True only when all 5 required identity fields are present and non-empty."""
    for key in REQUIRED_IDENTITY_FIELDS:
        if not str(event.get(key) or "").strip():
            return False
    return True


def event_matches_context(event: dict[str, Any], ctx: ExecutionContext) -> bool:
    """Strictly correlate a proxy audit event to one execution.

    All 5 identity fields (execution_id, run_id, target_id, python_version, stage)
    MUST be present and non-empty on both event and ctx, and MUST ALL match.
    Partial identity matches and untagged time-window fallbacks are strictly forbidden.
    """
    if not ctx.has_complete_identity() or not event_has_complete_identity(event):
        return False
    for key in REQUIRED_IDENTITY_FIELDS:
        if str(event.get(key) or "").strip() != str(getattr(ctx, key) or "").strip():
            return False
    return True


def count_unassociated_denials_in_window(
    unassociated_log_path: Path | None,
    ctx: ExecutionContext,
) -> tuple[int, str]:
    """Check if unassociated_events.jsonl recorded any network_denied during ctx's window.

    Historical unassociated events outside [window_start_utc, window_end_utc] are ignored
    so they cannot pollute unrelated executions.
    Returns (count_in_window, status).
    """
    if unassociated_log_path is None or not Path(unassociated_log_path).exists():
        return 0, "absent"
    start = _parse_utc(ctx.window_start_utc)
    end = _parse_utc(ctx.window_end_utc)
    if start is None or end is None:
        return 0, "no_window"
    try:
        raw = Path(unassociated_log_path).read_bytes()
    except OSError:
        return 0, "unreadable"
    events, malformed, truncated = _parse_jsonl_lines(raw)
    hits = 0
    for ev in events:
        if str(ev.get("action") or "") != "network_denied":
            continue
        ev_ts = _parse_utc(str(ev.get("utc") or ""))
        if ev_ts is not None and start <= ev_ts <= end:
            hits += 1
    if truncated or malformed:
        return hits, "corrupt_unassociated"
    return hits, "ok"


def read_proxy_audit_for_execution(
    audit_log_path: Path | None,
    ctx: ExecutionContext,
    *,
    only_action: str | None = "network_denied",
    unassociated_log_path: Path | None = None,
) -> AuditReadResult:
    """Read and filter an execution-scoped proxy audit log for events strictly bound to ctx.

    - Missing file -> status="missing"
    - Truncated final line / read error -> status="truncated_or_corrupt"
    - Malformed JSON lines -> status="malformed"
    - Missing required identity fields or conflicting identity -> status="identity_mismatch"
    - Unassociated network_denied inside ctx's UTC window -> status="unassociated_denial"
    - Empty file (with no unassociated denials in window) -> status="empty"
    - Otherwise -> status="ok"

    Missing/corrupt/unattributed events NEVER invent network_denied matches.
    """
    unassoc_hits, _ = count_unassociated_denials_in_window(unassociated_log_path, ctx)

    if audit_log_path is None:
        return AuditReadResult(
            matched_events=(),
            status="missing",
            lines_read=0,
            lines_skipped_malformed=0,
            truncated_final_line=False,
            unassociated_denials_in_window=unassoc_hits,
        )
    path = Path(audit_log_path)
    if not path.exists():
        return AuditReadResult(
            matched_events=(),
            status="missing",
            lines_read=0,
            lines_skipped_malformed=0,
            truncated_final_line=False,
            unassociated_denials_in_window=unassoc_hits,
        )
    try:
        raw = path.read_bytes()
    except OSError:
        return AuditReadResult(
            matched_events=(),
            status="truncated_or_corrupt",
            lines_read=0,
            lines_skipped_malformed=0,
            truncated_final_line=False,
            unassociated_denials_in_window=unassoc_hits,
        )
    if not raw.strip():
        status = "unassociated_denial" if unassoc_hits > 0 else "empty"
        return AuditReadResult(
            matched_events=(),
            status=status,
            lines_read=0,
            lines_skipped_malformed=0,
            truncated_final_line=False,
            unassociated_denials_in_window=unassoc_hits,
        )

    events, malformed, truncated = _parse_jsonl_lines(raw)
    matched: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    missing_identity = 0
    identity_mismatch = 0

    for ev in events:
        if only_action is not None and str(ev.get("action") or "") != only_action:
            continue
        if not event_has_complete_identity(ev):
            missing_identity += 1
            continue
        if not event_matches_context(ev, ctx):
            # In an execution-scoped file, any event not matching ctx is an identity conflict.
            identity_mismatch += 1
            continue
        eid = str(ev.get("event_id") or "")
        if eid:
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
        matched.append(ev)

    if truncated:
        status = "truncated_or_corrupt"
    elif malformed > 0:
        status = "malformed"
    elif identity_mismatch > 0 or missing_identity > 0:
        status = "identity_mismatch"
    elif unassoc_hits > 0:
        status = "unassociated_denial"
    else:
        status = "ok"

    return AuditReadResult(
        matched_events=tuple(matched),
        status=status,
        lines_read=len(events),
        lines_skipped_malformed=malformed,
        truncated_final_line=truncated,
        missing_identity_events=missing_identity,
        identity_mismatch_events=identity_mismatch,
        unassociated_denials_in_window=unassoc_hits,
    )


def enrich_event_for_context(event: dict[str, Any], ctx: ExecutionContext) -> dict[str, Any]:
    """Return a copy of event with host-authoritative correlation fields from ctx."""
    out = dict(event)
    for k in REQUIRED_IDENTITY_FIELDS:
        v = str(getattr(ctx, k, "") or "").strip()
        if v:
            out[k] = v
    if not out.get("event_id"):
        out["event_id"] = uuid.uuid4().hex
    if not out.get("utc"):
        out["utc"] = datetime.now(timezone.utc).isoformat()
    return out
