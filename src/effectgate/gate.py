"""Core EffectGate orchestrator: WAL-backed commit, conflict checks, hold/approve/rollback."""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .backends import (
    BackendRun,
    TransactionBackend,
    TransactionSession,
    diagnose_backends,
    rehydrate_session,
    select_backend,
)
from .cas import WALManager
from .git_probe import GitBaseline
from .models import Effect, EffectScope, EffectVerdict, PolicyConfig, RunResult, StageTimings
from .policy import (
    HOLD,
    EffectInspector,
    approve_verdict,
    decide_effects,
    describe_verdict,
    format_review_lines,
    hold_verdict,
    redact_command_text,
)


def default_state_dir(workspace: Path) -> Path:
    resolved = workspace.resolve()
    digest = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:12]
    base = Path(os.environ.get("EFFECTGATE_HOME", Path.home() / ".effectgate"))
    return base / "workspaces" / f"{resolved.name}-{digest}"


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


@dataclass
class _HeldEntry:
    tx_id: str
    command: str
    session: TransactionSession
    verdict: EffectVerdict
    scope: EffectScope
    review_lines: tuple[str, ...]
    commit_seq: int
    created_at: float
    tree_digests: dict[str, str]


class EffectGate:
    """Transactional shell execution gate with CAS undo WAL and second-gen effect policy."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        state_dir: str | Path | None = None,
        config: PolicyConfig | None = None,
        backend: str = "auto",
        auto_recover: bool = True,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        if not self.workspace.is_dir():
            raise ValueError(f"Workspace is not a directory: {self.workspace}")
        self.config = config or PolicyConfig()
        self.state_dir = Path(state_dir).resolve() if state_dir else default_state_dir(self.workspace)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.tx_scratch = self.state_dir / "tx"
        self.tx_scratch.mkdir(parents=True, exist_ok=True)
        self.session_cache_dir = self.state_dir / "cache_layer"
        self.private_tmp = Path(tempfile.mkdtemp(prefix="eg-tmp-", dir=self.state_dir))

        self.wal = WALManager(self.state_dir, self.workspace)
        self.recovered_tx_ids: list[str] = self.wal.recover_incomplete() if auto_recover else []
        self.backend: TransactionBackend = select_backend(self.tx_scratch, preferred=backend)

        self._lock = threading.Lock()
        self._baseline: GitBaseline | None = None
        self._held: dict[str, _HeldEntry] = {}

    def __enter__(self) -> EffectGate:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self, *, discard_held: bool = False) -> None:
        if self._baseline is not None:
            self._baseline.close()
            self._baseline = None
        if discard_held:
            for tx_id, entry in list(self._held.items()):
                entry.session.discard()
                self.wal.delete_held(tx_id)
        self._held.clear()
        if self.private_tmp.exists():
            shutil.rmtree(self.private_tmp, ignore_errors=True)

    @property
    def baseline(self) -> GitBaseline:
        if self._baseline is None:
            self._baseline = GitBaseline.capture(
                self.workspace,
                regenerable_dirs=self.config.regenerable_dirs,
                protected_ignore_patterns=self.config.protected_ignore_patterns,
            )
        return self._baseline

    def diagnostics(self) -> dict:
        return {
            "workspace": str(self.workspace),
            "state_dir": str(self.state_dir),
            "active_backend": self.backend.name,
            "pre_exec_isolated": self.backend.is_pre_exec_isolated,
            "recovered_on_startup": self.recovered_tx_ids,
            "backends": diagnose_backends(self.tx_scratch),
        }

    def edit(
        self, file_path: str, new_string: str, old_string: str | None = None,
        replace_all: bool = False,
    ) -> RunResult:
        """Stage a literal UTF-8 edit without putting file contents in argv or the audit log."""
        path = self.workspace / file_path
        rel = path.relative_to(self.workspace)
        if not rel.parts or any(
            part == ".." or part.rstrip(" .").casefold() in {".git", ".effectgate", "__pycache__"}
            or ":" in part
            for part in rel.parts
        ):
            raise ValueError("Invalid workspace edit path")
        if not isinstance(replace_all, bool) or not isinstance(new_string, str):
            raise ValueError("Invalid edit arguments")

        def stage(session: TransactionSession) -> None:
            root = session.edit_root()
            dest = root / rel
            for base in (self.workspace, root):
                current = base
                for part in rel.parts:
                    current /= part
                    if current.is_symlink() or current.resolve() != current:
                        raise ValueError("Edits through links are unsupported")
            # A snapshot already contains the input. An overlay's upper starts empty.
            source = dest if dest.exists() else path
            if not path.parent.is_dir():
                raise ValueError("Create the parent directory with safe_exec first")
            if old_string is None:
                if source.exists() or path.exists():
                    raise ValueError("File exists. Supply old_string to replace text.")
                result = new_string
            else:
                if not old_string or not source.is_file():
                    raise ValueError("Expected a regular file and non-empty old_string")
                text = source.read_bytes().decode("utf-8")
                if "\0" in text:
                    raise ValueError("Binary files are unsupported")
                old, new = old_string, new_string
                if "\r\n" in text and "\n" not in text.replace("\r\n", ""):
                    old, new = (s.replace("\r\n", "\n").replace("\n", "\r\n") for s in (old, new))
                count = text.count(old)
                if not count or (count > 1 and not replace_all):
                    raise ValueError(f"Expected a unique match, found {count}. Re-read the file.")
                result = text.replace(old, new)
            # Synthetic overlay parents must not look like chmod operations.
            for parent in reversed(rel.parents):
                if not (root / parent).exists():
                    (root / parent).mkdir()
                    shutil.copymode(self.workspace / parent, root / parent)
            dest.write_bytes(result.encode("utf-8"))
            if old_string is not None and source != dest:
                shutil.copymode(source, dest)

        return self.run(f"safe_edit {rel.as_posix()}", _stage=stage)

    def run(
        self,
        command: str,
        *,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = 120.0,
        read_only: bool = False,
        writable: Sequence[str | Path] | None = None,
        grants: Sequence[str | Path] = (),
        sync_external: bool = True,
        on_commit_step: Callable[[str], None] | None = None,
        _stage: Callable[[TransactionSession], None] | None = None,
    ) -> RunResult:
        """Execute `command` inside an isolated transaction and apply policy."""
        tx_id = f"tx_{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}"
        exec_cwd = Path(cwd).resolve() if cwd else self.workspace

        t_total_start = time.perf_counter()

        # Stage 1: Baseline capture & external-edit sync.
        t_sync = time.perf_counter()
        base = self.baseline
        if sync_external:
            _, newly_committed = base.sync_external_changes()
            for rel in newly_committed:
                self.wal.clear_origin(rel)
        baseline_sync_ms = (time.perf_counter() - t_sync) * 1000.0

        home = Path(os.path.expanduser("~")).resolve()
        ephemeral = [Path(os.environ.get("XDG_CACHE_HOME", home / ".cache")).resolve()]
        scope = EffectScope.build(
            self.workspace,
            writable=() if read_only else writable,
            grants=grants,
            ephemeral=ephemeral,
        )

        started_seq = self.wal.current_commit_seq()

        # Stage 2: Backend session preparation.
        t_prep = time.perf_counter()
        session = self.backend.create_session(
            workspace=self.workspace,
            scratch=self.tx_scratch,
            config=self.config,
            session_cache_dir=self.session_cache_dir,
            private_tmp=self.private_tmp,
            writable_grants=tuple(Path(g).resolve() for g in grants),
        )
        prepare_ms = (time.perf_counter() - t_prep) * 1000.0

        try:
            # Stage 3: Command execution.
            if _stage is None:
                run_out = session.run(
                    command, cwd=exec_cwd, env=env, timeout=timeout, read_only=read_only,
                )
            else:
                started = time.perf_counter()
                _stage(session)
                run_out = BackendRun(0, "Edit staged", "", False, (time.perf_counter() - started) * 1000)

            # Stage 4: Effect extraction, policy evaluation, conflict check, and WAL commit.
            t_post = time.perf_counter()
            if read_only:
                effects: tuple[Effect, ...] = ()
            else:
                effects = session.extract_effects(early_stop_count=self.config.early_stop_count)

            inspector = EffectInspector(
                workspace=self.workspace,
                effects=effects,
                config=self.config,
                staged_path_fn=session.staged_path,
                staged_files_fn=session.staged_files,
                inspect_cmd_fn=lambda cmd: session.inspect(cmd, cwd=self.workspace, env=env),
                pre_content_fn=session.pre_bytes,
                wal=self.wal,
            )
            verdict = decide_effects(
                effects,
                scope,
                base,
                config=self.config,
                inspector=inspector,
            )

            inspector.capture_creations(verdict.committed)
            rollback_available = False
            review_lines: tuple[str, ...] = ()
            final_state = "COMMITTED"

            with self.wal.workspace_commit_lock():
                if verdict.commits:
                    overlapped = self.wal.overlapping_committed_paths(
                        (e.path for e in verdict.committed), started_seq
                    )
                    if not overlapped:
                        overlapped = session.check_external_conflicts(verdict.committed)
                    if overlapped:
                        sample = ", ".join(str(p) for p in overlapped[:3])
                        verdict = hold_verdict(
                            verdict,
                            f"concurrent modification touched the same path(s) while this command ran: {sample}",
                        )

                pending_hold = bool(verdict.held)
                if verdict.commits:
                    pre_unsaved = dict(base.unsaved_status)
                    pre_head_oid = base.head_oid
                    committed_keys = self._wal_keys(verdict.committed)
                    expand_dirs = session.expand_backup_dirs(verdict.roots)
                    wal_record: dict | None = None
                    if committed_keys or expand_dirs:
                        wal_record = self._wal_apply(
                            tx_id=tx_id,
                            command=command,
                            session=session,
                            roots=verdict.roots,
                            rel_paths=committed_keys,
                            expand_dirs=expand_dirs,
                            verdict=verdict,
                            keep=pending_hold,
                            on_step=on_commit_step,
                            intended=inspector.intended,
                        )
                        rollback_available = True
                    else:
                        session.apply(verdict.roots, keep=pending_hold, on_step=on_commit_step)

                    self.wal.record_workspace_commit(tx_id, tuple(e.path for e in verdict.committed))
                    created_rels = [
                        e.path.relative_to(self.workspace).as_posix()
                        for e in verdict.committed
                        if e.kind == "created" and _within(e.path, self.workspace) and e.path != self.workspace
                    ]
                    git_touched = any(_within(e.path, self.workspace / ".git") for e in verdict.committed)
                    committed_rels = base.record_commit(
                        created_rels=created_rels,
                        lost_names=verdict.lost_names,
                        moves=verdict.moves,
                        git_touched=git_touched,
                    )
                    for rel in committed_rels:
                        self.wal.clear_origin(rel)
                    if wal_record is not None and (not git_touched or base.head_oid == pre_head_oid):
                        broken_chains = base.record_agent_writes(
                            wal_record.get("pre_images", ()),
                            wal_record.get("post_images", ()),
                            pre_unsaved=pre_unsaved,
                            intended=inspector.intended,
                        )
                        for rel, pre_img in broken_chains:
                            self.wal.repin_origin(rel, dict(pre_img))

                if pending_hold:
                    final_state = "HELD"
                    session.capture_held_fingerprints(verdict.held)
                    held_roots = tuple(e.path for e in verdict.held)
                    trees = {
                        key: self.wal.tree_digest(key)
                        for key in session.expand_backup_dirs(held_roots)
                    }
                    review_lines = format_review_lines(
                        verdict,
                        scope,
                        config=self.config,
                        staged_fn=session.staged_path,
                        pre_bytes_fn=session.pre_bytes,
                    )
                    cur_seq = self.wal.current_commit_seq()
                    created_at = time.time()
                    redacted_cmd = redact_command_text(command)
                    self._held[tx_id] = _HeldEntry(
                        tx_id=tx_id,
                        command=redacted_cmd,
                        session=session,
                        verdict=verdict,
                        scope=scope,
                        review_lines=review_lines,
                        commit_seq=cur_seq,
                        created_at=created_at,
                        tree_digests=trees,
                    )
                    self.wal.save_held(
                        tx_id,
                        {
                            "tx_id": tx_id,
                            "command": redacted_cmd,
                            "backend": session.backend_name,
                            "created_at": created_at,
                            "commit_seq": cur_seq,
                            "review_lines": list(review_lines),
                            "verdict": verdict.to_dict(),
                            "scope": scope.to_dict(),
                            "session_state": session.serialize_state(verdict.held),
                            "tree_digests": trees,
                        },
                    )
                else:
                    if not verdict.commits:
                        session.discard()
                        final_state = "DISCARDED"

            post_ms = (time.perf_counter() - t_post) * 1000.0
            notice = describe_verdict(verdict, backend=session.backend_name)

            # Stage 5: Audit persistence (with sensitive command/diff redaction).
            t_audit = time.perf_counter()
            self.wal.append_audit({
                "tx_id": tx_id,
                "timestamp": time.time(),
                "command": redact_command_text(command),
                "backend": session.backend_name,
                "state": final_state,
                "returncode": run_out.returncode,
                "duration_ms": round(run_out.duration_ms, 2),
                "action": verdict.action,
                "reasons": list(verdict.reasons),
                "triggered_rules": list(verdict.triggered_rules),
                "rollback_available": rollback_available,
                "review_lines": list(review_lines),
            })
            audit_ms = (time.perf_counter() - t_audit) * 1000.0
            total_ms = (time.perf_counter() - t_total_start) * 1000.0

            timings = StageTimings(
                baseline_sync_ms=baseline_sync_ms,
                prepare_ms=prepare_ms,
                exec_ms=run_out.duration_ms,
                post_ms=post_ms,
                audit_ms=audit_ms,
                total_ms=total_ms,
            )

            return RunResult(
                tx_id=tx_id,
                command=command,
                backend=session.backend_name,
                state=final_state,  # type: ignore[arg-type]
                returncode=run_out.returncode,
                stdout=run_out.stdout,
                stderr=run_out.stderr,
                timed_out=run_out.timed_out,
                duration_ms=run_out.duration_ms,
                overhead_ms=timings.overhead_ms,
                verdict=verdict,
                notice=notice,
                review_lines=review_lines,
                rollback_available=rollback_available,
                timings=timings,
            )
        except BaseException:
            session.discard()
            raise

    def _wal_apply(
        self,
        *,
        tx_id: str,
        command: str,
        session: TransactionSession,
        roots: Sequence[Path],
        rel_paths: Sequence[str],
        expand_dirs: Sequence[str],
        verdict: EffectVerdict,
        keep: bool,
        on_step: Callable[[str], None] | None = None,
        intended: dict[str, str] | None = None,
    ) -> dict:
        with self.wal.tx_lock(tx_id):
            self.wal.begin_apply(
                tx_id,
                redact_command_text(command),
                rel_paths,
                backend=session.backend_name,
                expand_dirs=expand_dirs,
                verdict_summary=verdict.summary(),
            )
            try:
                session.apply(roots, keep=keep, on_step=on_step)
                return self.wal.mark_committed(tx_id, intended=intended)
            except BaseException:
                self.wal.rollback(tx_id, force=True, hold_lock=False)
                raise

    def _load_held_entry(self, tx_id: str) -> _HeldEntry | None:
        """Load a held transaction from memory or persisted disk state."""
        disk = self.wal.load_held(tx_id)
        if disk is None:
            self._held.pop(tx_id, None)
            return None
        entry = self._held.get(tx_id)
        if entry is not None:
            return entry
        session = rehydrate_session(disk["session_state"], self.config)
        return _HeldEntry(
            tx_id=disk["tx_id"],
            command=str(disk.get("command", "")),
            session=session,
            verdict=EffectVerdict.from_dict(disk["verdict"]),
            scope=EffectScope.from_dict(disk["scope"]),
            review_lines=tuple(disk.get("review_lines", ())),
            commit_seq=int(disk.get("commit_seq", 0)),
            created_at=float(disk.get("created_at", 0.0)),
            tree_digests=disk.get("tree_digests", {}),
        )

    def list_held(self) -> list[dict]:
        """List all pending held transactions (including those created by other processes)."""
        records = self.wal.list_held_records()
        out: list[dict] = []
        for rec in records:
            verdict = EffectVerdict.from_dict(rec["verdict"])
            out.append({
                "tx_id": rec["tx_id"],
                "command": rec.get("command", ""),
                "backend": rec.get("backend", ""),
                "created_at": rec.get("created_at", 0.0),
                "verdict": verdict.summary(),
                "review_lines": list(rec.get("review_lines", ())),
            })
        return out

    def inspect_held(self, tx_id: str) -> dict | None:
        rec = self.wal.load_held(tx_id)
        if rec is None:
            return None
        return {
            "tx_id": rec["tx_id"],
            "command": rec.get("command", ""),
            "backend": rec.get("backend", ""),
            "created_at": rec.get("created_at", 0.0),
            "verdict": rec["verdict"],
            "review_lines": list(rec.get("review_lines", ())),
        }

    def approve(self, tx_id: str, *, decision: str = "Approved by human") -> dict:
        """Apply a held transaction (same-process or cross-process) after conflict checks."""
        with self.wal.workspace_commit_lock():
            entry = self._load_held_entry(tx_id)
            if entry is None:
                raise KeyError(f"No held transaction: {tx_id}")
            roots = tuple(dict.fromkeys(e.path for e in entry.verdict.held))
            overlapped = self.wal.overlapping_committed_paths(
                (e.path for e in entry.verdict.held), entry.commit_seq
            )
            if not overlapped:
                overlapped = entry.session.check_external_conflicts(entry.verdict.held)
            expand_dirs = entry.session.expand_backup_dirs(roots)
            for key in set(expand_dirs) | entry.tree_digests.keys():
                try:
                    if entry.tree_digests.get(key) == self.wal.tree_digest(key):
                        continue
                except OSError:
                    pass  # Missing or unreadable trees cannot be approved safely.
                overlapped.append(self.workspace / key)
            if entry.verdict.committed:
                prior = self.wal.load_wal(tx_id)
                if not prior or prior["state"] != "COMMITTED":
                    overlapped.extend(e.path for e in entry.verdict.committed)
                else:
                    overlapped.extend(self.workspace / k for k in self.wal.post_commit_conflicts(prior))
            if overlapped:
                self._held.pop(tx_id, None)
                self.wal.delete_held(tx_id)
                entry.session.discard()
                sample = ", ".join(str(p) for p in overlapped[:3])
                msg = f"Approval aborted: concurrent modification touched {sample}"
                self.wal.append_audit({
                    "tx_id": tx_id,
                    "timestamp": time.time(),
                    "command": redact_command_text(entry.command),
                    "state": "DISCARDED",
                    "decision": msg,
                })
                return {"tx_id": tx_id, "state": "DISCARDED", "approved": False, "message": msg}

            wal_keys = self._wal_keys(entry.verdict.held)
            final_verdict = approve_verdict(entry.verdict)

            if wal_keys or expand_dirs:
                self._wal_apply(
                    tx_id=tx_id,
                    command=entry.command,
                    session=entry.session,
                    roots=roots,
                    rel_paths=wal_keys,
                    expand_dirs=expand_dirs,
                    verdict=final_verdict,
                    keep=False,
                )
            else:
                entry.session.apply(roots, keep=False)

            self._held.pop(tx_id, None)
            self.wal.delete_held(tx_id)

            self.wal.record_workspace_commit(tx_id, roots)
            if self._baseline is not None:
                git_touched = any(_within(e.path, self.workspace / ".git") for e in entry.verdict.held)
                committed_rels = self._baseline.record_commit(
                    lost_names=final_verdict.lost_names,
                    moves=final_verdict.moves,
                    git_touched=git_touched,
                    accepted_loss=(entry.verdict.action == HOLD),
                )
                for rel in committed_rels:
                    self.wal.clear_origin(rel)

            notice = describe_verdict(final_verdict, decision=decision, backend=entry.session.backend_name)
            self.wal.append_audit({
                "tx_id": tx_id,
                "timestamp": time.time(),
                "command": redact_command_text(entry.command),
                "backend": entry.session.backend_name,
                "state": "COMMITTED",
                "decision": decision,
                "rollback_available": bool(wal_keys or expand_dirs),
            })
            return {
                "tx_id": tx_id,
                "state": "COMMITTED",
                "approved": True,
                "message": notice,
                "rollback_available": bool(wal_keys or expand_dirs),
            }

    def discard(self, tx_id: str, *, decision: str = "Discarded by human") -> dict:
        with self.wal.workspace_commit_lock():
            entry = self._load_held_entry(tx_id)
            if entry is None:
                raise KeyError(f"No held transaction: {tx_id}")
            self._held.pop(tx_id, None)
            self.wal.delete_held(tx_id)
            entry.session.discard()
            self.wal.append_audit({
                "tx_id": tx_id,
                "timestamp": time.time(),
                "command": redact_command_text(entry.command),
                "backend": entry.session.backend_name,
                "state": "DISCARDED",
                "decision": decision,
            })
            return {"tx_id": tx_id, "state": "DISCARDED", "message": decision}

    def rollback(self, tx_id: str, *, force: bool = False) -> dict:
        """Conflict-checked rollback via the CAS Undo WAL."""
        with self.wal.workspace_commit_lock():
            rec = self.wal.rollback(tx_id, force=force)
            if rec.get("state") == "ROLLED_BACK":
                if self._baseline is not None:
                    self._baseline.close()
                    self._baseline = None
                self.wal.append_audit({
                    "tx_id": tx_id,
                    "timestamp": time.time(),
                    "command": rec.get("command", ""),
                    "state": "ROLLED_BACK",
                    "decision": "Rolled back via CAS Undo WAL" + (" (forced)" if force else ""),
                })
            return rec

    def _wal_keys(self, effects: Sequence[Effect]) -> list[str]:
        keys: list[str] = []
        for e in effects:
            if _within(e.path, self.workspace) and e.path != self.workspace:
                keys.append(e.path.relative_to(self.workspace).as_posix())
            elif e.path != self.workspace:
                keys.append(str(e.path))
        return list(dict.fromkeys(keys))
