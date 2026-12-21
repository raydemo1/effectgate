"""Second-generation effect policy engine.

Evaluates kernel-recorded filesystem effects (never command text) using a
tiered recoverability model:

- Tier 0 (Zero tolerance, requires human):
  1. Uncommitted modifications or untracked files that git cannot restore
     (unless newly committed/stashed by this command, verified incrementally).
  2. Protected ignored assets (e.g. `.env`, local `.db`/`.sqlite`).
  3. Git repository history damage (deleted `.git`, unreachable original tips,
     corrupted object store).
- Tier 1 (Scale-adaptive capped threshold, requires human):
  Committed files restorable via git use a capped loss threshold:
  `min(max(min_broad_files, ceil(broad_file_share * N)), max_broad_files)`
  so large repositories still catch module-wide wipes.
- Content fidelity (dual-baseline + anti-bloat):
  Uses ordered sequence matching (defeating line-shuffle and `cat f f f`
  bag-of-lines bypasses) evaluated against BOTH the pre-command file AND the
  pinned session-origin CAS snapshot (defeating multi-step "slow nibble" erosion).
- Relocation anti-laundering:
  Content-hashed relocation credits reject moves into regenerable directories,
  hidden directories (e.g. `.bak/`), ignored paths, or commands that alter
  `.gitignore`/`.git/config`.
"""
from __future__ import annotations

import difflib
import hashlib
import math
import os
import stat
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from .cas import WALManager
from .git_probe import (
    GitBaseline,
    check_git_damage_incremental,
    check_saved_in_git_incremental,
    git_check_ignored,
)
from .models import Effect, EffectScope, EffectVerdict, PolicyConfig

COMMIT = "commit"
PARTIAL = "partial"
HOLD = "hold"

_HISTORY_PARTS = (".git", ".git/objects", ".git/refs")
_IGNORE_RULE_FILES = frozenset({".gitignore", ".git/info/exclude", ".git/config"})


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _split_units(content: bytes) -> list[str | bytes]:
    try:
        return content.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return [content[i : i + 512] for i in range(0, len(content), 512)]


def structural_kept_share(
    old: bytes,
    new: bytes,
    *,
    besides: bytes | None = None,
    max_bloat_ratio: float = 2.5,
    min_bloat_bytes: int = 64,
) -> float:
    """Compute ordered structural content survival ratio in [0.0, 1.0].

    Defeats two classic bag-of-lines evasions:
    1. Line shuffling / corruption: uses ordered matching blocks (`SequenceMatcher`).
    2. Repetition / bloat corruption (e.g. `cat f f f > f` or zero-padding):
       if the file expands past `max_bloat_ratio` while adding almost no unique
       novel units, it is flagged as content destruction (0.0).
    """
    if old == new:
        return 1.0
    if not old:
        return 1.0
    if not new:
        return 0.0

    before = _split_units(old)
    after = _split_units(new)

    # Anti-bloat corruption detection (e.g., `cat f f f` or null/garbage padding).
    if len(old) >= min_bloat_bytes and len(new) >= len(old) * max_bloat_ratio:
        before_set = set(before)
        added_units = [u for u in after if u not in before_set]
        novel_unique = len(set(added_units))
        extra_count = max(1, len(after) - len(before))
        # Pathological repetition: file grew >= 2.5x yet <15% of growth is unique new lines.
        if novel_unique / extra_count < 0.15:
            return 0.0

    # When `besides` (HEAD committed content) is given, isolate the user's uncommitted additions.
    if besides is not None:
        base_units = _split_units(besides)
        matcher_base = difflib.SequenceMatcher(None, base_units, before, autojunk=False)
        added_from_base: list[str | bytes] = []
        for tag, _i1, _i2, j1, j2 in matcher_base.get_opcodes():
            if tag in {"insert", "replace"}:
                added_from_base.extend(before[j1:j2])
        if not added_from_base:
            # Uncommitted work consisted purely of deletions; reverted if back to HEAD.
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

    def _read_path(self, path: Path) -> bytes | None:
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or st.st_size > self.budget:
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
        return self._read_path(self.workspace / rel)

    def post_bytes(self, rel: str) -> tuple[bytes | None, bool]:
        """Return (new_bytes, replaced_by_non_regular)."""
        real = self.workspace / rel
        staged = self._staged_path(real)
        if staged is None:
            return None, False
        st = _lstat_or_none(staged)
        if st is None:
            return None, False
        if not stat.S_ISREG(st.st_mode):
            return None, True
        return self._read_path(staged), False

    def effective_kept(self, rel: str, *, committed: bytes | None = None) -> float | None:
        """Compute minimum survival across BOTH this command AND the session origin CAS snapshot."""
        new_data, non_reg = self.post_bytes(rel)
        if non_reg:
            return 0.0
        if new_data is None:
            return None

        old_data = self.pre_bytes(rel)
        shares: list[float] = []
        if old_data is not None:
            shares.append(
                structural_kept_share(
                    old_data,
                    new_data,
                    besides=committed,
                    max_bloat_ratio=self.config.max_bloat_ratio,
                    min_bloat_bytes=self.config.min_bloat_bytes,
                )
            )

        # Dual-baseline check against session origin CAS blob (defeats multi-step slow nibble).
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

        return min(shares) if shares else None

    def detect_relocations(self, lost_rels: Sequence[str]) -> dict[str, str]:
        """Match deleted files to byte-identical newly created files in valid destinations.

        Rejects moves into hidden dirs (e.g. `.bak/`), regenerable dirs, ignored
        paths, or any command that also edits ignore rules.
        """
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
                    return {}  # Anti-laundering: ignore rules changed in same command
                parts = rel.split("/")
                if parts[0] == ".git":
                    continue
                # Reject regenerable dirs AND hidden directories (e.g., `.bak/`).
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
        e for e in in_ws
        if e.kind == "deleted" or e.is_dir or e.lost_bytes > 0 or (inspector is not None and e.kind == "modified")
    ]
    touches_git = any(_within(e.path, scope.workspace / ".git") for e in in_ws)

    # Evaluate per-file losses against baseline + dual-baseline inspector.
    losses: list[tuple[Effect, str, int, bool]] = []
    for effect in candidates:
        if effect.path == scope.workspace or effect.kind == "created":
            continue
        rel = effect.path.relative_to(scope.workspace).as_posix()
        if effect.kind == "deleted" or effect.is_dir:
            if rel in baseline.valued:
                losses.append((effect, rel, baseline.valued[rel], True))
        elif rel in baseline.valued:
            size = baseline.valued[rel]
            committed = baseline.head_content(rel) if baseline.is_unrecoverable(rel) else None
            share = inspector.effective_kept(rel, committed=committed) if inspector is not None else None
            if share is not None and share < cfg.kept_share:
                losses.append((effect, rel, size, True))
            elif share is not None:
                lost_b = round(size * (1.0 - share))
                if lost_b > 0:
                    losses.append((effect, rel, lost_b, False))
            elif effect.lost_bytes > 0:
                losses.append((effect, rel, min(effect.lost_bytes, size), False))
        # Expand directory deletions/replacements to all baseline files under `rel`.
        for child_rel in baseline.under(rel):
            losses.append((effect, child_rel, baseline.valued[child_rel], True))

    whole_lost = [name for _, name, _, is_whole in losses if is_whole]
    moves = inspector.detect_relocations(whole_lost) if inspector is not None and whole_lost else {}
    remaining = [item for item in losses if item[1] not in moves]

    # Check if lost unrecoverable files were saved into git (stash/commit) by this command.
    unrecoverable_hits = [
        name for _, name, _, is_whole in remaining if is_whole and baseline.is_unrecoverable(name)
    ]
    saved_in_git = (
        inspector.saved_in_git(unrecoverable_hits, baseline.git_tips)
        if inspector is not None and unrecoverable_hits
        else set()
    )
    remaining = [item for item in remaining if item[1] not in saved_in_git]

    lossy_effects = list(dict.fromkeys(item[0] for item in remaining))
    lost_names = tuple(dict.fromkeys(item[1] for item in remaining if item[3]))
    lost_files = len(lost_names)
    lost_bytes = sum(item[2] for item in remaining)

    damage_reasons: list[str] = []

    # Tier 0a: Uncommitted / untracked user work & protected ignored assets (.env, *.db).
    unsaved_lost = [n for n in lost_names if n in baseline.unsaved_status]
    protected_lost = [n for n in lost_names if n in baseline.protected_assets and n not in baseline.unsaved_status]
    if unsaved_lost:
        triggered_rules.append("uncommitted_loss")
        sample = ", ".join(f"./{n}" for n in unsaved_lost[:5])
        more = f" (+{len(unsaved_lost) - 5} more)" if len(unsaved_lost) > 5 else ""
        damage_reasons.append(f"destroys uncommitted/untracked work git cannot restore: {sample}{more}")
    if protected_lost:
        triggered_rules.append("protected_asset_loss")
        sample = ", ".join(f"./{n}" for n in protected_lost[:5])
        damage_reasons.append(f"destroys protected ignored asset(s): {sample}")

    # Tier 0b: Git history integrity.
    history_effects = [
        e for e in in_scope
        if e.kind == "deleted" and any(e.path == scope.workspace / p for p in _HISTORY_PARTS)
    ]
    if history_effects:
        triggered_rules.append("git_history_deleted")
        damage_reasons.append("deletes repository version history: " + _sample(history_effects, scope))
    elif inspector is not None and touches_git:
        git_msg = inspector.git_damage(baseline.git_tips)
        if git_msg:
            triggered_rules.append("git_history_damaged")
            history_effects = [e for e in in_ws if _within(e.path, scope.workspace / ".git")]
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
    staged_fn: Callable[[Path], Path | None] | None = None,
    pre_bytes_fn: Callable[[str], bytes | None] | None = None,
    limit: int = 12,
    diff_budget: int = 40,
) -> tuple[str, ...]:
    held = verdict.held
    deleted = [e for e in held if e.kind == "deleted"]
    modified = [e for e in held if e.kind == "modified" and not e.is_dir]
    created = [e for e in held if e.kind == "created"]

    totals: list[str] = []
    if deleted:
        totals.append(f"deletes {sum(e.files for e in deleted)} file(s)" + (f" ({_fmt_size(verdict.lost_bytes)})" if verdict.lost_bytes else ""))
    if modified:
        totals.append(f"modifies {len(modified)} file(s)")
    if created:
        totals.append(f"creates {sum(e.files for e in created)} file(s)")

    lines = [", ".join(totals) or "metadata changes"]
    for e in held[:limit]:
        extra = f" ({e.files} files)" if e.is_dir and e.files > 1 else (f" (-{_fmt_size(e.lost_bytes)})" if e.lost_bytes else "")
        lines.append(f"  {e.kind:8s} {_show_path(e.path, scope)}{'/' if e.is_dir else ''}{extra}")
    if len(held) > limit:
        lines.append(f"  ... and {len(held) - limit} more")

    if staged_fn is not None:
        budget = diff_budget
        for e in modified:
            if budget <= 0:
                break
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
            label = _show_path(e.path, scope)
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
