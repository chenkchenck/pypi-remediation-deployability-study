"""Admission contract for a future per-cell scratch mount.

The provisioner must supply independently measured filesystem data.
A host bind and a per-file ulimit cannot attest an aggregate quota.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class ScratchEvidence:
    quota_bytes: int | None
    quota_inodes: int | None
    free_bytes: int
    free_inodes: int
    isolated: bool
    nodev: bool
    nosuid: bool

def admit(evidence: ScratchEvidence, required_bytes: int, required_inodes: int) -> None:
    if min(required_bytes, required_inodes) <= 0:
        raise ValueError("invalid approved budget")
    if not (evidence.isolated and evidence.nodev and evidence.nosuid):
        raise ValueError("scratch boundary")
    if not evidence.quota_bytes or not evidence.quota_inodes:
        raise ValueError("unconfirmed quota")
    if evidence.free_bytes > evidence.quota_bytes or evidence.free_inodes > evidence.quota_inodes:
        raise ValueError("impossible capacity")
    if evidence.free_bytes < required_bytes or evidence.free_inodes < required_inodes:
        raise ValueError("insufficient scratch capacity")
