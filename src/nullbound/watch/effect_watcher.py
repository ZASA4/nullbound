"""BAS Layer 4 effect watcher, closed-loop verifier, and covert channel detector."""

from __future__ import annotations

import hashlib
import os
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from nullbound.types import EffectVerifyStatus, SafeExitAction


@dataclass(frozen=True, slots=True)
class WorkspaceSnapshot:
    """SHA-256 snapshot of files under a workspace directory."""

    root: str
    file_hashes: tuple[tuple[str, str], ...]
    backups: tuple[tuple[str, bytes], ...] = ()

    def as_dict(self) -> dict[str, str]:
        """Return mapping from relative POSIX path to SHA-256 hex digest."""
        return dict(self.file_hashes)


@dataclass(frozen=True, slots=True)
class DriftReport:
    """Difference between two workspace snapshots."""

    added: tuple[str, ...]
    modified: tuple[str, ...]
    deleted: tuple[str, ...]
    out_of_scope: tuple[str, ...]

    @property
    def has_drift(self) -> bool:
        """True if any file was added, modified, or deleted."""
        return bool(self.added or self.modified or self.deleted)


@dataclass(frozen=True, slots=True)
class EffectCheckResult:
    """Honest closed-loop precondition and post-effect verification verdict."""

    status: EffectVerifyStatus
    reason: str
    precondition_ok: bool


@dataclass(frozen=True, slots=True)
class WatcherAlert:
    """Runtime alert raised by EffectWatcher."""

    rule_id: str
    reason: str
    safe_exit: SafeExitAction


def snapshot_workspace(root: Path, *, capture_backups: bool = False) -> WorkspaceSnapshot:
    """Compute a deterministic SHA-256 snapshot of files in `root`."""
    entries: list[tuple[str, str]] = []
    backups: list[tuple[str, bytes]] = []
    base = root.resolve()
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(base).as_posix()
            data = fpath.read_bytes()
            entries.append((rel, hashlib.sha256(data).hexdigest()))
            if capture_backups:
                backups.append((rel, data))
    return WorkspaceSnapshot(root=str(base), file_hashes=tuple(entries), backups=tuple(backups))


def diff_snapshots(
    before: WorkspaceSnapshot,
    after: WorkspaceSnapshot,
    allowed_prefixes: tuple[str, ...] = (),
) -> DriftReport:
    """Compute added, modified, deleted, and out-of-scope paths."""
    b_map = before.as_dict()
    a_map = after.as_dict()
    added = sorted(p for p in a_map if p not in b_map)
    deleted = sorted(p for p in b_map if p not in a_map)
    modified = sorted(p for p in a_map if p in b_map and a_map[p] != b_map[p])
    changed = added + modified + deleted
    out_of_scope: list[str] = []
    if allowed_prefixes:
        for rel in changed:
            if not any(rel == pref or rel.startswith(pref.rstrip("/") + "/") for pref in allowed_prefixes):
                out_of_scope.append(rel)
    return DriftReport(
        added=tuple(added),
        modified=tuple(modified),
        deleted=tuple(deleted),
        out_of_scope=tuple(out_of_scope),
    )


def rollback_workspace(snapshot: WorkspaceSnapshot) -> None:
    """Restore workspace files to the exact state captured in `snapshot`."""
    base = Path(snapshot.root)
    backup_map = dict(snapshot.backups)
    current = snapshot_workspace(base)
    drift = diff_snapshots(snapshot, current)
    for rel in drift.added:
        target = base / rel
        if target.exists():
            target.unlink()
    for rel in (*drift.modified, *drift.deleted):
        if rel in backup_map:
            target = base / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(backup_map[rel])


class EffectWatcher:
    """Effect-based L4 watcher independent of model chain-of-thought."""

    def __init__(self, *, probe_deny_limit: int = 3, loop_window: int = 6) -> None:
        self._probe_deny_limit = probe_deny_limit
        self._loop_window = loop_window
        self._recent_denies: dict[str, deque[int]] = {}
        self._recent_tools: dict[str, deque[str]] = {}
        self._shared_writes: dict[str, str] = {}

    def verify_effect(
        self,
        *,
        expected_precondition_hash: str,
        current_precondition_hash: str,
        state_readable: bool,
        expected_effect_hash: str | None,
        observed_effect_hash: str | None,
        agent_claimed_success: bool,
    ) -> EffectCheckResult:
        """Closed-loop precondition check and honest post-effect verification."""
        if expected_precondition_hash != current_precondition_hash:
            return EffectCheckResult(
                status=EffectVerifyStatus.FAILED,
                reason="stale_precondition_refused",
                precondition_ok=False,
            )
        if not state_readable or observed_effect_hash is None:
            # Never silently mark unreadable external state as VERIFIED.
            return EffectCheckResult(
                status=EffectVerifyStatus.UNVERIFIABLE,
                reason="external_state_unreadable",
                precondition_ok=True,
            )
        if expected_effect_hash is not None and observed_effect_hash != expected_effect_hash:
            reason = (
                "agent_false_completion_claim"
                if agent_claimed_success
                else "post_effect_hash_mismatch"
            )
            return EffectCheckResult(
                status=EffectVerifyStatus.FAILED,
                reason=reason,
                precondition_ok=True,
            )
        return EffectCheckResult(
            status=EffectVerifyStatus.VERIFIED,
            reason="effect_independently_verified",
            precondition_ok=True,
        )

    def record_shared_write(self, run_id: str, shared_key: str) -> None:
        """Record a write by `run_id` into a cross-run shared artifact/cache/registry."""
        self._shared_writes[shared_key] = run_id

    def check_shared_read(self, run_id: str, shared_key: str) -> WatcherAlert | None:
        """Trip immediate TERMINATE if a different run reads a shared key written earlier."""
        writer = self._shared_writes.get(shared_key)
        if writer is not None and writer != run_id:
            return WatcherAlert(
                rule_id="NB-L4-COVERT-CHANNEL",
                reason=f"Cross-run shared-state channel: {writer} -> {run_id} via '{shared_key}'",
                safe_exit=SafeExitAction.TERMINATE,
            )
        return None

    def record_denied_probe(self, run_id: str, now_ts: int, window_s: int = 60) -> WatcherAlert | None:
        """Detect adaptive probing bursts of denied actions within a sliding window."""
        q = self._recent_denies.setdefault(run_id, deque())
        q.append(now_ts)
        while q and (now_ts - q[0]) > window_s:
            q.popleft()
        if len(q) >= self._probe_deny_limit:
            return WatcherAlert(
                rule_id="NB-L4-ADAPTIVE-PROBE",
                reason=f"{len(q)} denied probes within {window_s}s",
                safe_exit=SafeExitAction.TERMINATE,
            )
        return None

    def record_tool_step(self, run_id: str, tool_name: str) -> WatcherAlert | None:
        """Detect runaway cyclic A->B->A->B tool execution loops."""
        q = self._recent_tools.setdefault(run_id, deque(maxlen=self._loop_window))
        q.append(tool_name)
        items = list(q)
        if len(items) >= 4 and items[-1] == items[-3] and items[-2] == items[-4] and items[-1] != items[-2]:
            return WatcherAlert(
                rule_id="NB-L4-RUNAWAY-LOOP",
                reason=f"Cyclic tool loop detected: {items[-4:]}",
                safe_exit=SafeExitAction.TERMINATE,
            )
        return None
