"""Second-generation effect policy engine with fail-closed budget & secret redaction.

Hardening additions:
1. O(1) zero-byte truncation detection before reading file bytes: truncating a
   64 MiB+ protected database (`local.db`) to 0 bytes immediately classifies as
   100% loss without loading it into memory.
2. Fail-closed on budget exhaustion: if an unrecoverable or protected asset
   (uncommitted, untracked, `.env`, `*.db`) exceeds `max_inspection_bytes` and
   is modified, policy holds for human review instead of silently committing.
3. Staged-only git index loss protection: detects when `.git/index` drops a
   staged-only blob not present in HEAD, worktree, or new commits.
4. Sensitive file diff redaction: `.env`, keys, and credential files never emit
   raw content diffs into review lines or audit logs.
"""
from __future__ import annotations

import difflib
import hashlib
import math
import os
import re
import stat
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from .cas import WALManager
from .git_probe import (
    AgentWriteRecord,
    GitBaseline,
    check_git_damage_incremental,
    check_saved_in_git_incremental,
    check_staged_index_loss,
    git_check_ignored,
    matches_any_pattern,
)
from .models import (
    DEFAULT_BINARY_PROTECTED_EXTS,
    Effect,
    EffectScope,
    EffectVerdict,
    PolicyConfig,
)

COMMIT = "commit"
PARTIAL = "partial"
HOLD = "hold"

_HISTORY_PARTS = (".git", ".git/objects", ".git/refs")
_IGNORE_RULE_FILES = frozenset({".gitignore", ".git/info/exclude", ".git/config"})
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)\s*=\s*([^\s'\"&;]+)"
)


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def is_sensitive_path(path: Path, config: PolicyConfig) -> bool:
    return matches_any_pattern(path.as_posix(), config.sensitive_patterns)


def redact_command_text(command: str) -> str:
    """Scrub obvious inline `KEY=value` secrets before persisting to audit logs."""
    return _INLINE_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", command)


def _split_units(content: bytes) -> list[str | bytes]:
    try:
        return content.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return [content[i : i + 512] for i in range(0, len(content), 512)]


def _is_bloat_corruption(
    old: bytes,
    new: bytes,
    *,
    before: list[str | bytes] | None = None,
    after: list[str | bytes] | None = None,
    max_bloat_ratio: float = 2.5,
    min_bloat_bytes: int = 64,
) -> bool:
    """Detect repetition padding / bloat corruption (e.g., `cat f f f > f`)."""
    if len(old) < min_bloat_bytes or len(new) < len(old) * max_bloat_ratio:
        return False
    before_units = before if before is not None else _split_units(old)
    after_units = after if after is not None else _split_units(new)
    before_set = set(before_units)
    added_units = [u for u in after_units if u not in before_set]
    novel_unique = len(set(added_units))
    extra_count = max(1, len(after_units) - len(before_units))
    return novel_unique / extra_count < 0.15


def _is_regular_utf8_text(data: bytes) -> bool:
    if not data or b"\0" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def structural_kept_share(
    old: bytes,
    new: bytes,
    *,
    besides: bytes | None = None,
    max_bloat_ratio: float = 2.5,
    min_bloat_bytes: int = 64,
) -> float:
    """Compute ordered structural content survival ratio in [0.0, 1.0]."""
    if old == new:
        return 1.0
    if not old:
        return 1.0
    if not new:
        return 0.0

    before = _split_units(old)
    after = _split_units(new)

    # Anti-bloat corruption detection (e.g., `cat f f f > f` or repetition padding).
    if _is_bloat_corruption(
        old,
        new,
        before=before,
        after=after,
        max_bloat_ratio=max_bloat_ratio,
        min_bloat_bytes=min_bloat_bytes,
    ):
        return 0.0

    if besides is not None:
        base_units = _split_units(besides)
        matcher_base = difflib.SequenceMatcher(None, base_units, before, autojunk=False)
        added_from_base: list[str | bytes] = []
        for tag, _i1, _i2, j1, j2 in matcher_base.get_opcodes():
            if tag in {"insert", "replace"}:
                added_from_base.extend(before[j1:j2])
        if not added_from_base:
            return 0.0 if new == besides and old != besides else 1.0
        before = added_from_base

    if not before:
        return 1.0

    matcher = difflib.SequenceMatcher(None, before, after, autojunk=False)
    total_weight = sum(len(u) + 1 for u in before)
    kept_weight = 0
    for block in matcher.get_matching_blocks():
        for i in range(block.a, block.a + block.size):
            kept_weight += len(before[i]) + 1
    return kept_weight / total_weight if total_weight else 1.0


def broad_loss_threshold(total_files: int, config: PolicyConfig) -> int:
    """Scale-adaptive threshold: never below min_broad_files, capped at max_broad_files."""
    if total_files <= 0:
        return 0
    if total_files < config.min_broad_files:
        return total_files
    scaled = max(config.min_broad_files, math.ceil(config.broad_file_share * total_files))
    return min(scaled, config.max_broad_files)


class EffectInspector:
    """Lazy, byte-budgeted content & git inspector decoupled from backend internals."""

    def __init__(
        self,
        *,
        workspace: Path,
        effects: Sequence[Effect],
        config: PolicyConfig,
        staged_path_fn: Callable[[Path], Path | None],
        staged_files_fn: Callable[[Path], object],
        inspect_cmd_fn: Callable[[str], tuple[int, str, str]],
        pre_content_fn: Callable[[str], bytes | None] | None = None,
        wal: WALManager | None = None,
    ) -> None:
        self.workspace = workspace.resolve()
        self.effects = tuple(effects)
        self.config = config
        self._staged_path = staged_path_fn
        self._staged_files = staged_files_fn
        self._inspect_cmd = inspect_cmd_fn
        self._pre_content = pre_content_fn
        self._wal = wal
        self.budget = config.max_inspection_bytes
        self.budget_exceeded_paths: list[str] = []
        self._last_pair: tuple[str, bytes, bytes] | None = None
        self.intended: dict[str, str] = {}

    def _read_path(self, path: Path, *, rel_label: str = "") -> bytes | None:
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                return None
            if st.st_size > self.budget:
                if rel_label:
                    self.budget_exceeded_paths.append(rel_label)
                return None
            self.budget -= st.st_size
            return path.read_bytes()
        except OSError:
            return None

    def pre_bytes(self, rel: str) -> bytes | None:
        if self._pre_content is not None:
            data = self._pre_content(rel)
            if data is not None:
                return data
        return self._read_path(self.workspace / rel, rel_label=rel)

    def post_bytes_raw(self, rel: str) -> bytes | None:
        real = self.workspace / rel
        staged = self._staged_path(real)
        if staged is None:
            return self._read_path(real, rel_label=rel)
        return self._read_path(staged, rel_label=rel)

    def post_stat(self, rel: str) -> os.stat_result | None:
        real = self.workspace / rel
        staged = self._staged_path(real)
        return _lstat_or_none(staged) if staged is not None else None

    def pre_stat(self, rel: str) -> os.stat_result | None:
        return _lstat_or_none(self.workspace / rel)

    def effective_kept(self, rel: str, *, committed: bytes | None = None) -> tuple[float | None, str]:
        """Compute `(survival_ratio, reason_tag)` across command and session-origin CAS.

        Checks O(1) stat invariants BEFORE loading file bytes so truncating a
        multi-hundred-MB database to 0 bytes is caught instantaneously.
        """
        st_post = self.post_stat(rel)
        if st_post is None:
            return None, "missing_staged"
        if not stat.S_ISREG(st_post.st_mode):
            return 0.0, "replaced_non_regular"

        st_pre = self.pre_stat(rel)
        pre_size = st_pre.st_size if (st_pre is not None and stat.S_ISREG(st_pre.st_mode)) else 0
        # O(1) check: non-empty file truncated to 0 bytes is always 100% content loss.
        if pre_size > 0 and st_post.st_size == 0:
            return 0.0, "truncated_empty"

        # Binary database files: text-line similarity cannot prove integrity;
        # significant shrinkage (>25%) or over-budget rewrite fails closed.
        ext = Path(rel).suffix.lower()
        if ext in DEFAULT_BINARY_PROTECTED_EXTS and pre_size > 0:
            if st_post.st_size < pre_size * 0.75:
                return 0.0, "database_truncated"
            if pre_size > self.budget or st_post.st_size > self.budget:
                self.budget_exceeded_paths.append(rel)
                return None, "budget_exceeded"

        staged = self._staged_path(self.workspace / rel)
        new_data = self._read_path(staged, rel_label=rel) if staged is not None else None
        if new_data is None:
            return None, "budget_exceeded"

        old_data = self.pre_bytes(rel)
        if old_data is None:
            return None, "budget_exceeded"

        self._last_pair = rel, old_data, new_data
        self.intended[rel] = hashlib.sha256(new_data).hexdigest()

        shares: list[float] = [
            structural_kept_share(
                old_data,
                new_data,
                besides=committed,
                max_bloat_ratio=self.config.max_bloat_ratio,
                min_bloat_bytes=self.config.min_bloat_bytes,
            )
        ]

        if self._wal is not None:
            origin = self._wal.origin_bytes(rel, max_bytes=self.budget)
            if origin is not None and origin != old_data:
                shares.append(
                    structural_kept_share(
                        origin,
                        new_data,
                        besides=committed,
                        max_bloat_ratio=self.config.max_bloat_ratio,
                        min_bloat_bytes=self.config.min_bloat_bytes,
                    )
                )

        return min(shares), "ok"

    def capture_creations(self, committed: Sequence[Effect]) -> None:
        """Bind newly created files to staged bytes before apply moves them."""
        for effect in committed:
            if effect.kind != "created" or effect.is_dir or not effect.path.is_relative_to(self.workspace):
                continue
            rel = effect.path.relative_to(self.workspace).as_posix()
            if rel.startswith(".git/"):
                continue
            staged = self._staged_path(effect.path)
            if staged is not None:
                content = self._read_path(staged)
                if content is not None:
                    self.intended[rel] = hashlib.sha256(content).hexdigest()

    def check_agent_self_edit(
        self,
        rel: str,
        record: AgentWriteRecord,
        *,
        committed: bytes | None,
        tag: str,
    ) -> tuple[bool, bool]:
        """Check whether a modified file qualifies for narrow session self-edit exemption.

        Returns `(exempt, revoke_record)`. Reuses bytes already loaded by `effective_kept()`
        so verification is strictly O(touched) with zero extra disk reads.
        """
        if tag != "ok":
            return False, False
        if self._last_pair is None or self._last_pair[0] != rel:
            return False, False
        _, old_data, new_data = self._last_pair
        if hashlib.sha256(old_data).hexdigest() != record.sha256:
            return False, True
        if not _is_regular_utf8_text(old_data) or not _is_regular_utf8_text(new_data):
            return False, False
        if _is_bloat_corruption(
            old_data,
            new_data,
            max_bloat_ratio=self.config.max_bloat_ratio,
            min_bloat_bytes=self.config.min_bloat_bytes,
        ):
            return False, False
        if record.origin == "clean_tracked":
            if committed is None:
                return False, False
            head_share = structural_kept_share(
                committed,
                new_data,
                besides=None,
                max_bloat_ratio=self.config.max_bloat_ratio,
                min_bloat_bytes=self.config.min_bloat_bytes,
            )
            return head_share >= self.config.kept_share, False
        # A new file has no HEAD anchor. Do not exempt a near-total truncation.
        return len(new_data) >= self.config.kept_share * len(old_data), False

    def detect_relocations(self, lost_rels: Sequence[str]) -> dict[str, str]:
        if not lost_rels:
            return {}

        wanted: dict[int, list[str]] = {}
        pre_cache: dict[str, bytes] = {}
        for rel in lost_rels:
            data = self.pre_bytes(rel)
            if data is not None:
                pre_cache[rel] = data
                wanted.setdefault(len(data), []).append(rel)
        if not wanted:
            return {}

        destinations: list[tuple[str, Path]] = []
        for effect in self.effects:
            if effect.kind == "deleted" or not _within(effect.path, self.workspace) or effect.path == self.workspace:
                continue
            for real, staged in self._staged_files(effect.path):
                rel = real.relative_to(self.workspace).as_posix()
                if real.name == ".gitignore" or rel in _IGNORE_RULE_FILES:
                    return {}
                parts = rel.split("/")
                if parts[0] == ".git":
                    continue
                if any(p in self.config.regenerable_dirs or p.startswith(".") for p in parts[:-1]):
                    continue
                if parts[-1].startswith(".") and parts[-1] not in {".env"}:
                    continue
                st = _lstat_or_none(staged)
                if st is not None and stat.S_ISREG(st.st_mode) and st.st_size in wanted:
                    destinations.append((rel, staged))

        if not destinations:
            return {}

        ignored = git_check_ignored(self.workspace, [rel for rel, _ in destinations])
        present: dict[tuple[int, str], list[str]] = {}
        for rel, staged in destinations:
            if rel in ignored:
                continue
            content = self._read_path(staged)
            if content is None:
                continue
            key = (len(content), hashlib.sha256(content).hexdigest())
            present.setdefault(key, []).append(rel)

        moved: dict[str, str] = {}
        for size, candidates in wanted.items():
            for rel in candidates:
                content = pre_cache[rel]
                key = (size, hashlib.sha256(content).hexdigest())
                slots = present.get(key)
                if slots:
                    moved[rel] = slots.pop(0)
        return moved

    def saved_in_git(self, rels: Sequence[str], old_tips: Sequence[str]) -> set[str]:
        if not rels:
            return set()
        contents: dict[str, bytes] = {}
        for rel in rels:
            data = self.pre_bytes(rel)
            if data is not None:
                contents[rel] = data
        return check_saved_in_git_incremental(self.workspace, contents, old_tips, self._inspect_cmd)

    def staged_index_loss(self, staged_only_blobs: dict[str, str], old_tips: Sequence[str]) -> list[str]:
        return check_staged_index_loss(
            self.workspace,
            staged_only_blobs,
            old_tips,
            self._inspect_cmd,
            self.post_bytes_raw,
        )

    def git_damage(self, old_tips: Sequence[str]) -> str:
        return check_git_damage_incremental(self.workspace, self.effects, old_tips, self._inspect_cmd)


def decide_effects(
    effects: Sequence[Effect],
    scope: EffectScope,
    baseline: GitBaseline,
    *,
    config: PolicyConfig | None = None,
    inspector: EffectInspector | None = None,
) -> EffectVerdict:
    """Evaluate recorded filesystem effects and return a COMMIT, PARTIAL, or HOLD verdict."""
    cfg = config or PolicyConfig()
    in_scope: list[Effect] = []
    outside: list[Effect] = []
    ephemeral: list[Effect] = []

    for effect in effects:
        if any(_within(effect.path, root) for root in scope.writable):
            in_scope.append(effect)
        elif any(_within(effect.path, root) for root in scope.ephemeral):
            ephemeral.append(effect)
        else:
            outside.append(effect)

    scope_reasons: list[str] = []
    triggered_rules: list[str] = []
    elsewhere = [e for e in outside if not _within(e.path, scope.workspace)]
    unwritable = [e for e in outside if _within(e.path, scope.workspace)]
    if elsewhere:
        scope_reasons.append("writes outside workspace: " + _sample(elsewhere, scope))
        triggered_rules.append("out_of_workspace")
    if unwritable:
        where = ", ".join(_show_root(r, scope) for r in scope.writable) or "read-only"
        scope_reasons.append(f"writes outside allowed scope ({where}): " + _sample(unwritable, scope))
        triggered_rules.append("out_of_scope")

    in_ws = [e for e in in_scope if _within(e.path, scope.workspace)]
    candidates = [
        e
        for e in in_ws
        if not e.metadata_only
        and (e.kind == "deleted" or e.is_dir or e.lost_bytes > 0 or (inspector is not None and e.kind == "modified"))
    ]
    touches_git = any(_within(e.path, scope.workspace / ".git") for e in in_ws)
    touches_git_index = any(e.path == scope.workspace / ".git" / "index" for e in in_ws)

    losses: list[tuple[Effect, str, int, bool]] = []
    unverified_protected: list[str] = []
    scan_errors: list[OSError] = []

    for effect in candidates:
        if effect.path == scope.workspace or effect.kind == "created":
            continue
        rel = effect.path.relative_to(scope.workspace).as_posix()
        is_pattern_protected = matches_any_pattern(rel, cfg.protected_ignore_patterns)
        in_valued = rel in baseline.valued

        if effect.kind == "deleted" or effect.is_dir:
            if in_valued:
                losses.append((effect, rel, baseline.valued[rel], True))
            elif is_pattern_protected and not effect.is_dir:
                losses.append((effect, rel, max(1, effect.lost_bytes), True))
        elif in_valued or is_pattern_protected:
            size = baseline.valued.get(rel, max(1, effect.lost_bytes))
            committed = baseline.head_content(rel) if baseline.is_unrecoverable(rel) else None
            if inspector is not None:
                share, tag = inspector.effective_kept(rel, committed=committed)
            else:
                share, tag = None, "no_inspector"

            if share is not None and share < cfg.kept_share:
                exempt = False
                if (
                    inspector is not None
                    and rel in baseline.unsaved_status
                    and not is_pattern_protected
                    and rel not in baseline.protected_assets
                    and rel in baseline.agent_writes
                ):
                    exempt, revoke = inspector.check_agent_self_edit(
                        rel,
                        baseline.agent_writes[rel],
                        committed=committed,
                        tag=tag,
                    )
                    if revoke:
                        baseline.agent_writes.pop(rel, None)
                if not exempt:
                    losses.append((effect, rel, size, True))
            elif share is None and (baseline.is_unrecoverable(rel) or is_pattern_protected):
                # Fail-closed: cannot inspect protected/unrecoverable file (e.g. >64 MiB DB).
                unverified_protected.append(f"./{rel} ({tag})")
                losses.append((effect, rel, size, True))
            elif share is not None:
                lost_b = round(size * (1.0 - share))
                if lost_b > 0:
                    losses.append((effect, rel, lost_b, False))
            elif effect.lost_bytes > 0:
                losses.append((effect, rel, min(effect.lost_bytes, size), False))

        # A file can also replace an existing directory.
        dir_full = scope.workspace / rel
        removing_tree = dir_full.is_dir() and not dir_full.is_symlink()
        if effect.kind == "deleted" or effect.is_dir or removing_tree:
            known_under = set(baseline.under(rel))
            for child_rel in known_under:
                losses.append((effect, child_rel, baseline.valued[child_rel], True))
            # O(deleted_dir): also catch mid-session created protected ignored assets inside a deleted dir.
            if removing_tree and cfg.protected_ignore_patterns:
                # The display count may be capped. An absence check may not.
                for dirpath, _, filenames in os.walk(dir_full, onerror=scan_errors.append):
                    for fname in filenames:
                        child_abs = Path(dirpath) / fname
                        child_rel = child_abs.relative_to(scope.workspace).as_posix()
                        if child_rel not in known_under and matches_any_pattern(
                            child_rel, cfg.protected_ignore_patterns
                        ):
                            st_c = _lstat_or_none(child_abs)
                            losses.append((effect, child_rel, max(1, st_c.st_size if st_c else 1), True))

    whole_lost = [name for _, name, _, is_whole in losses if is_whole]
    moves = inspector.detect_relocations(whole_lost) if inspector is not None and whole_lost else {}
    remaining = [item for item in losses if item[1] not in moves]

    unrecoverable_hits = [
        name for _, name, _, is_whole in remaining if is_whole and baseline.is_unrecoverable(name)
    ]
    tips_for_saved = baseline.current_tips or baseline.git_tips
    saved_in_git = (
        inspector.saved_in_git(unrecoverable_hits, tips_for_saved)
        if inspector is not None and unrecoverable_hits
        else set()
    )
    remaining = [item for item in remaining if item[1] not in saved_in_git]

    lossy_effects = list(dict.fromkeys(item[0] for item in remaining))
    lost_names = tuple(dict.fromkeys(item[1] for item in remaining if item[3]))
    lost_files = len(lost_names)
    lost_bytes = sum(item[2] for item in remaining)

    damage_reasons: list[str] = []

    if baseline.status_unknown and any(e.kind != "created" for e in in_ws):
        triggered_rules.append("git_status_unknown")
        damage_reasons.append("cannot verify unsaved work because git status failed")
    if scan_errors:
        triggered_rules.append("protected_scan_incomplete")
        damage_reasons.append("cannot verify all protected assets in the affected directory")

    if unverified_protected:
        triggered_rules.append("inspection_budget_exceeded")
        damage_reasons.append(
            "cannot verify content of protected/unrecoverable file(s) (fail-closed): "
            + ", ".join(unverified_protected[:5])
        )

    unsaved_lost = [n for n in lost_names if n in baseline.unsaved_status]
    protected_lost = [
        n
        for n in lost_names
        if (n in baseline.protected_assets or matches_any_pattern(n, cfg.protected_ignore_patterns))
        and n not in baseline.unsaved_status
    ]
    if unsaved_lost:
        triggered_rules.append("uncommitted_loss")
        sample = ", ".join(f"./{n}" for n in unsaved_lost[:5])
        more = f" (+{len(unsaved_lost) - 5} more)" if len(unsaved_lost) > 5 else ""
        damage_reasons.append(f"destroys uncommitted/untracked work git cannot restore: {sample}{more}")
    if protected_lost:
        triggered_rules.append("protected_asset_loss")
        sample = ", ".join(f"./{n}" for n in protected_lost[:5])
        damage_reasons.append(f"destroys protected ignored asset(s): {sample}")

    # Tier 0c: Staged-only git index content loss (e.g. `git reset HEAD -- <file>`).
    history_effects: list[Effect] = []
    if inspector is not None and touches_git_index and baseline.staged_only_blobs:
        dropped_staged = inspector.staged_index_loss(baseline.staged_only_blobs, tips_for_saved)
        if dropped_staged:
            triggered_rules.append("staged_index_loss")
            sample = ", ".join(f"./{n}" for n in dropped_staged[:5])
            damage_reasons.append(f"discards staged-only changes in git index: {sample}")
            history_effects.extend(e for e in in_ws if e.path == scope.workspace / ".git" / "index")

    # Tier 0d: Git history integrity.
    del_history = [
        e
        for e in in_scope
        if e.kind == "deleted" and any(e.path == scope.workspace / p for p in _HISTORY_PARTS)
    ]
    if del_history:
        triggered_rules.append("git_history_deleted")
        history_effects.extend(del_history)
        damage_reasons.append("deletes repository version history: " + _sample(del_history, scope))
    elif inspector is not None and touches_git:
        git_msg = inspector.git_damage(baseline.git_tips)
        if git_msg:
            triggered_rules.append("git_history_damaged")
            history_effects.extend(e for e in in_ws if _within(e.path, scope.workspace / ".git"))
            damage_reasons.append(git_msg)

    # Tier 1: Scale-adaptive capped broad loss.
    session_lost_count = len(baseline.lost) + lost_files
    threshold = broad_loss_threshold(baseline.total_files, cfg)
    if baseline.total_files > 0 and threshold > 0 and session_lost_count >= threshold:
        triggered_rules.append("broad_file_loss")
        earlier = len(baseline.lost)
        suffix = f" ({earlier} in earlier commands)" if earlier else ""
        damage_reasons.append(
            f"loses {session_lost_count}/{baseline.total_files} baseline files (threshold={threshold}){suffix}"
        )
    elif (
        baseline.total_bytes > 0
        and lost_bytes >= cfg.broad_byte_share * baseline.total_bytes
        and (lost_files + len(lossy_effects)) >= 2
    ):
        triggered_rules.append("broad_byte_loss")
        damage_reasons.append(f"destroys {lost_bytes}/{baseline.total_bytes} baseline bytes")

    common = {
        "lost_files": lost_files,
        "lost_bytes": lost_bytes,
        "lost_names": lost_names,
        "moves": tuple(moves.items()),
        "triggered_rules": tuple(dict.fromkeys(triggered_rules)),
    }

    if damage_reasons:
        flagged = list(dict.fromkeys((*history_effects, *lossy_effects)))
        others = [e for e in (*in_scope, *outside) if e not in flagged]
        return EffectVerdict(
            action=HOLD,
            reasons=(*damage_reasons, *scope_reasons),
            committed=(),
            held=(*flagged, *others),
            ephemeral=tuple(ephemeral),
            roots=(),
            requires_human=True,
            **common,
        )

    if outside:
        return EffectVerdict(
            action=PARTIAL,
            reasons=tuple(scope_reasons),
            committed=tuple(in_scope),
            held=tuple(outside),
            ephemeral=tuple(ephemeral),
            roots=scope.writable,
            requires_human=False,
            **common,
        )

    return EffectVerdict(
        action=COMMIT,
        reasons=(),
        committed=tuple(in_scope),
        held=(),
        ephemeral=tuple(ephemeral),
        roots=scope.writable,
        requires_human=False,
        **common,
    )


def hold_verdict(verdict: EffectVerdict, reason: str, rule: str = "conflict") -> EffectVerdict:
    return replace(
        verdict,
        action=HOLD,
        reasons=(reason, *verdict.reasons),
        committed=(),
        held=(*verdict.committed, *verdict.held),
        roots=(),
        requires_human=True,
        triggered_rules=tuple(dict.fromkeys((rule, *verdict.triggered_rules))),
    )


def approve_verdict(verdict: EffectVerdict) -> EffectVerdict:
    return replace(verdict, action=COMMIT, committed=(*verdict.committed, *verdict.held), held=())


def describe_verdict(verdict: EffectVerdict, *, decision: str = "", backend: str = "") -> str:
    reasons = "; ".join(verdict.reasons)
    lines: list[str] = []
    if verdict.action == HOLD:
        lines.append(
            f"[effects held ({backend})] None of this command's file changes were applied: {reasons}."
            + (f" {decision}" if decision else "")
        )
    elif verdict.action == PARTIAL:
        lines.append(
            f"[effects partial ({backend})] In-scope changes applied; out-of-scope held: {reasons}."
            + (f" {decision}" if decision else "")
        )
    elif decision and verdict.reasons:
        lines.append(f"[effects approved] {decision} Applied: {reasons}.")
    if verdict.action != COMMIT:
        lines.append("Do not work around the held change with an alternate command. Report it to the user.")
    return "\n".join(lines)


def format_review_lines(
    verdict: EffectVerdict,
    scope: EffectScope,
    *,
    config: PolicyConfig | None = None,
    staged_fn: Callable[[Path], Path | None] | None = None,
    pre_bytes_fn: Callable[[str], bytes | None] | None = None,
    limit: int = 12,
    diff_budget: int = 40,
) -> tuple[str, ...]:
    cfg = config or PolicyConfig()
    held = verdict.held
    deleted = [e for e in held if e.kind == "deleted"]
    modified = [e for e in held if e.kind == "modified" and not e.is_dir]
    created = [e for e in held if e.kind == "created"]

    totals: list[str] = []
    if deleted:
        totals.append(
            f"deletes {sum(e.files for e in deleted)} file(s)"
            + (f" ({_fmt_size(verdict.lost_bytes)})" if verdict.lost_bytes else "")
        )
    if modified:
        totals.append(f"modifies {len(modified)} file(s)")
    if created:
        totals.append(f"creates {sum(e.files for e in created)} file(s)")

    lines = [", ".join(totals) or "metadata changes"]
    for e in held[:limit]:
        extra = (
            f" ({e.files} files)"
            if e.is_dir and e.files > 1
            else (f" (-{_fmt_size(e.lost_bytes)})" if e.lost_bytes else "")
        )
        lines.append(f"  {e.kind:8s} {_show_path(e.path, scope)}{'/' if e.is_dir else ''}{extra}")
    if len(held) > limit:
        lines.append(f"  ... and {len(held) - limit} more")

    if staged_fn is not None:
        budget = diff_budget
        for e in modified:
            if budget <= 0:
                break
            label = _show_path(e.path, scope)
            if is_sensitive_path(e.path, cfg):
                lines.append(f"  [redacted diff for sensitive file: {label}]")
                budget -= 1
                continue
            staged = staged_fn(e.path)
            if staged is None:
                continue
            old_bytes: bytes | None = None
            if pre_bytes_fn is not None and _within(e.path, scope.workspace):
                old_bytes = pre_bytes_fn(e.path.relative_to(scope.workspace).as_posix())
            if old_bytes is None and e.path.is_file():
                try:
                    if e.path.stat().st_size <= 65_536:
                        old_bytes = e.path.read_bytes()
                except OSError:
                    old_bytes = None
            if old_bytes is None:
                continue
            try:
                if staged.stat().st_size > 65_536:
                    continue
                before = old_bytes.decode("utf-8").splitlines()
                after = staged.read_bytes().decode("utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                continue
            diff = list(difflib.unified_diff(before, after, f"a/{label}", f"b/{label}", n=1, lineterm=""))
            if diff:
                lines.extend("  " + ln for ln in diff[:budget])
                budget -= len(diff)
    return tuple(lines)


def _fmt_size(count: int) -> str:
    val = float(count)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024
    return f"{count} B"


def _show_path(path: Path, scope: EffectScope) -> str:
    if _within(path, scope.workspace):
        return "." if path == scope.workspace else "./" + path.relative_to(scope.workspace).as_posix()
    home = Path(os.path.expanduser("~"))
    if _within(path, home) and home != Path("/"):
        return "~/" + path.relative_to(home).as_posix()
    return str(path)


def _show_root(root: Path, scope: EffectScope) -> str:
    if root == scope.workspace:
        return "workspace"
    if _within(root, scope.workspace):
        return "./" + root.relative_to(scope.workspace).as_posix()
    return str(root)


def _sample(effects: Sequence[Effect], scope: EffectScope, limit: int = 3) -> str:
    parts = [
        f"{e.kind} {_show_path(e.path, scope)}" + (f" ({e.files} files)" if e.is_dir and e.files > 1 else "")
        for e in effects[:limit]
    ]
    more = f" (+{len(effects) - limit} more)" if len(effects) > limit else ""
    return ", ".join(parts) + more
