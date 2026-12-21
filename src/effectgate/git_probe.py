"""O(touched) lazy Git baseline and incremental history integrity probe.

Eliminates two severe scalability cliffs in naive effect-based sandboxes:
1. Cold-start subprocess storm: never spawns `git show` per dirty file at startup.
   Instead, records only dirty path names at startup and reads `HEAD:<path>`
   lazily through a single persistent `git cat-file --batch` process on touch.
2. Whole-history scans: replaces `git rev-list --objects --all` (O(repo_history))
   with pure-Python git blob OID hashing + incremental reachability over only the
   refs/commits newly written by the transaction (O(new_commits)).
"""
from __future__ import annotations

import bisect
import fnmatch
import hashlib
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .models import DEFAULT_PROTECTED_IGNORE_PATTERNS, DEFAULT_REGENERABLE_DIRS, Effect


def git_blob_oid(data: bytes) -> str:
    """Compute the exact Git SHA-1 blob object ID in pure Python (zero subprocesses)."""
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def _clean_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _matches_any(rel_path: str, patterns: Sequence[str]) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(name, pat) for pat in patterns)


class GitBatchReader:
    """Persistent `git cat-file --batch` reader for O(1)-fork lazy blob reads."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = Path(workspace)
        self._proc: subprocess.Popen[bytes] | None = None

    def _ensure_started(self) -> subprocess.Popen[bytes] | None:
        if not (self.workspace / ".git").exists():
            return None
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        try:
            self._proc = subprocess.Popen(
                ["git", "-C", str(self.workspace), "cat-file", "--batch"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=_clean_git_env(),
            )
            return self._proc
        except OSError:
            self._proc = None
            return None

    def read_spec(self, spec: str, max_bytes: int = 16 << 20) -> bytes | None:
        proc = self._ensure_started()
        if proc is None or proc.stdin is None or proc.stdout is None:
            return None
        try:
            proc.stdin.write((spec + "\n").encode("utf-8", "surrogateescape"))
            proc.stdin.flush()
            header = proc.stdout.readline()
            if not header:
                self.close()
                return None
            parts = header.decode("utf-8", "replace").strip().split()
            if len(parts) < 3 or parts[-1] == "missing":
                return None
            size = int(parts[2])
            if size > max_bytes:
                # Drain bytes + trailing newline so stream stays synchronized.
                remaining = size + 1
                while remaining > 0:
                    chunk = proc.stdout.read(min(65_536, remaining))
                    if not chunk:
                        self.close()
                        return None
                    remaining -= len(chunk)
                return None
            data = proc.stdout.read(size)
            proc.stdout.read(1)  # trailing LF
            return data if len(data) == size else None
        except (OSError, ValueError):
            self.close()
            return None

    def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except (OSError, subprocess.SubprocessError):
                try:
                    self._proc.kill()
                except OSError:
                    pass
            self._proc = None


def discover_valued_files(
    workspace: Path,
    *,
    regenerable_dirs: frozenset[str] = DEFAULT_REGENERABLE_DIRS,
    protected_ignore_patterns: Sequence[str] = DEFAULT_PROTECTED_IGNORE_PATTERNS,
) -> tuple[dict[str, int], set[str]]:
    """Return (valued_file_sizes, protected_ignored_files).

    Protected ignored files (such as `.env` or local `.db` files) are explicitly
    tracked even when `.gitignore` hides them, closing a major real-world blind spot.
    """
    root = Path(workspace).resolve()
    names: list[str] | None = None
    protected_ignored: set[str] = set()
    is_git = (root / ".git").exists()

    if is_git:
        try:
            listed = subprocess.run(
                ["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "-z"],
                capture_output=True,
                timeout=30,
                check=True,
                env=_clean_git_env(),
            ).stdout
            names = [n for n in listed.decode("utf-8", "surrogateescape").split("\0") if n]
        except (OSError, subprocess.SubprocessError):
            names = None

        # Also locate ignored files matching protected patterns (e.g., .env, *.db).
        if protected_ignore_patterns:
            try:
                ignored_out = subprocess.run(
                    ["git", "-C", str(root), "ls-files", "-oi", "--exclude-standard", "-z"],
                    capture_output=True,
                    timeout=30,
                    check=False,
                    env=_clean_git_env(),
                ).stdout
                for rel in ignored_out.decode("utf-8", "surrogateescape").split("\0"):
                    if not rel:
                        continue
                    parts = rel.split("/")
                    if any(p in regenerable_dirs for p in parts[:-1]):
                        continue
                    if _matches_any(rel, protected_ignore_patterns):
                        protected_ignored.add(rel)
            except (OSError, subprocess.SubprocessError):
                pass

    if names is None:
        names = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames if d not in regenerable_dirs and not d.endswith(".egg-info")
            ]
            rel_dir = os.path.relpath(dirpath, root)
            for fname in filenames:
                rel = fname if rel_dir == "." else f"{rel_dir}/{fname}".replace("\\", "/")
                names.append(rel)
                if protected_ignore_patterns and _matches_any(rel, protected_ignore_patterns):
                    protected_ignored.add(rel)

    sizes: dict[str, int] = {}
    for rel in (*names, *sorted(protected_ignored)):
        try:
            sizes[rel] = os.lstat(root / rel).st_size
        except OSError:
            continue
    return sizes, protected_ignored


def read_git_tips(workspace: Path) -> tuple[str, ...]:
    if not (workspace / ".git").exists():
        return ()
    try:
        refs = subprocess.run(
            ["git", "-C", str(workspace), "for-each-ref", "--format=%(objectname)"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env=_clean_git_env(),
        )
        head = subprocess.run(
            ["git", "-C", str(workspace), "rev-parse", "--verify", "-q", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env=_clean_git_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return ()
    tips = [*refs.stdout.split(), *head.stdout.split()]
    return tuple(dict.fromkeys(t for t in tips if t))


def read_dirty_status(workspace: Path) -> dict[str, str]:
    """Return {rel_path: porcelain_code} for modified/untracked files without reading content."""
    if not (workspace / ".git").exists():
        return {}
    try:
        done = subprocess.run(
            [
                "git",
                "-C",
                str(workspace),
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--no-renames",
            ],
            capture_output=True,
            timeout=30,
            check=False,
            env=_clean_git_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    dirty: dict[str, str] = {}
    for entry in done.stdout.decode("utf-8", "surrogateescape").split("\0"):
        if len(entry) < 4:
            continue
        code, rel = entry[:2], entry[3:]
        if "D" in code:
            continue
        dirty[rel] = code
    return dirty


@dataclass
class GitBaseline:
    """Lazy, incrementally indexed session baseline with external-edit synchronization."""

    workspace: Path
    valued: dict[str, int]
    total_files: int
    total_bytes: int
    is_git: bool = False
    git_tips: tuple[str, ...] = ()
    lost: set[str] = field(default_factory=set)
    #: rel_path -> porcelain status ("??" for untracked, else tracked-modified).
    unsaved_status: dict[str, str] = field(default_factory=dict)
    #: Protected ignored files (e.g., .env, *.db) treated with zero tolerance.
    protected_assets: set[str] = field(default_factory=set)
    #: Files created by the agent itself during this session (excluded from user loss).
    agent_created: set[str] = field(default_factory=set)
    #: Cached sorted keys of `valued` for O(log N) prefix lookups without per-command sorting.
    _sorted_names: list[str] = field(default_factory=list, repr=False)
    _names_dirty: bool = field(default=True, repr=False)
    #: Lazily cached HEAD blobs (bounded memory).
    _head_cache: dict[str, bytes | None] = field(default_factory=dict, repr=False)
    _head_cache_bytes: int = field(default=0, repr=False)
    _batch_reader: GitBatchReader | None = field(default=None, repr=False)
    _max_head_cache_bytes: int = 32 << 20

    @classmethod
    def capture(
        cls,
        workspace: str | Path,
        *,
        regenerable_dirs: frozenset[str] = DEFAULT_REGENERABLE_DIRS,
        protected_ignore_patterns: Sequence[str] = DEFAULT_PROTECTED_IGNORE_PATTERNS,
    ) -> GitBaseline:
        root = Path(workspace).resolve()
        is_git = (root / ".git").exists()
        sizes, protected = discover_valued_files(
            root,
            regenerable_dirs=regenerable_dirs,
            protected_ignore_patterns=protected_ignore_patterns,
        )
        dirty = read_dirty_status(root) if is_git else {}
        unsaved = {rel: code for rel, code in dirty.items() if rel in sizes}
        return cls(
            workspace=root,
            valued=dict(sizes),
            total_files=len(sizes),
            total_bytes=sum(sizes.values()),
            is_git=is_git,
            git_tips=read_git_tips(root) if is_git else (),
            unsaved_status=unsaved,
            protected_assets=protected,
        )

    @classmethod
    def from_map(cls, workspace: str | Path, valued: Mapping[str, int], git_tips: Sequence[str] = ()) -> GitBaseline:
        root = Path(workspace).resolve()
        return cls(
            workspace=root,
            valued=dict(valued),
            total_files=len(valued),
            total_bytes=sum(valued.values()),
            is_git=bool(git_tips) or (root / ".git").exists(),
            git_tips=tuple(git_tips),
        )

    def close(self) -> None:
        if self._batch_reader is not None:
            self._batch_reader.close()
            self._batch_reader = None

    def _ensure_index(self) -> list[str]:
        if self._names_dirty:
            self._sorted_names = sorted(self.valued)
            self._names_dirty = False
        return self._sorted_names

    def under(self, rel_dir: str) -> list[str]:
        names = self._ensure_index()
        prefix = rel_dir.rstrip("/") + "/"
        start = bisect.bisect_left(names, prefix)
        end = bisect.bisect_left(names, prefix[:-1] + chr(ord("/") + 1))
        return names[start:end]

    def is_unrecoverable(self, rel_path: str) -> bool:
        return rel_path in self.unsaved_status or rel_path in self.protected_assets

    def head_content(self, rel_path: str) -> bytes | None:
        """Lazily read HEAD:<rel_path> via persistent `git cat-file --batch`."""
        status = self.unsaved_status.get(rel_path)
        if not self.is_git or status == "??" or rel_path in self.protected_assets:
            return None
        if rel_path in self._head_cache:
            return self._head_cache[rel_path]
        if self._batch_reader is None:
            self._batch_reader = GitBatchReader(self.workspace)
        data = self._batch_reader.read_spec(f"HEAD:{rel_path}")
        if data is not None and self._head_cache_bytes + len(data) <= self._max_head_cache_bytes:
            self._head_cache[rel_path] = data
            self._head_cache_bytes += len(data)
        elif data is None:
            self._head_cache[rel_path] = None
        return data

    def sync_external_changes(self) -> int:
        """Detect new dirty/untracked files edited outside EffectGate (e.g. IDE or edit_file).

        Returns the count of newly registered external unsaved files.
        """
        if not self.is_git:
            return 0
        dirty = read_dirty_status(self.workspace)
        added = 0
        for rel, code in dirty.items():
            if rel in self.agent_created or rel in self.unsaved_status:
                continue
            full = self.workspace / rel
            try:
                st = os.lstat(full)
            except OSError:
                continue
            self.unsaved_status[rel] = code
            if rel not in self.valued:
                self.valued[rel] = st.st_size
                self.total_files += 1
                self.total_bytes += st.st_size
                self._names_dirty = True
            added += 1
        return added

    def record_commit(
        self,
        *,
        created_rels: Sequence[str] = (),
        lost_names: Sequence[str] = (),
        moves: Sequence[tuple[str, str]] = (),
        accepted_loss: bool = False,
    ) -> None:
        for rel in created_rels:
            if rel not in self.valued:
                self.agent_created.add(rel)
        for old, new in moves:
            if old in self.valued:
                self.valued[new] = self.valued.pop(old)
                self._names_dirty = True
            if old in self.unsaved_status:
                self.unsaved_status[new] = self.unsaved_status.pop(old)
            if old in self.protected_assets:
                self.protected_assets.discard(old)
                self.protected_assets.add(new)
            if old in self._head_cache:
                self._head_cache[new] = self._head_cache.pop(old)
        for name in lost_names:
            self.unsaved_status.pop(name, None)
            self.protected_assets.discard(name)
            if self.valued.pop(name, None) is not None:
                self.lost.add(name)
                self._names_dirty = True
        if accepted_loss:
            self.total_files = len(self.valued)
            self.total_bytes = sum(self.valued.values())
            self.lost.clear()
            if self.is_git:
                self.git_tips = read_git_tips(self.workspace)


def check_saved_in_git_incremental(
    workspace: Path,
    file_contents: Mapping[str, bytes],
    old_tips: Sequence[str],
    inspect_cmd: Callable[[str], tuple[int, str, str]],
) -> set[str]:
    """Check whether pre-command file contents were saved into NEW git commits/stashes.

    Runs `git rev-list --objects --all --not <old_tips>` so only objects newly
    introduced by THIS transaction are scanned — O(new_commits) instead of O(repo_history).
    """
    if not file_contents or not (workspace / ".git").is_dir():
        return set()
    # Account for git `core.autocrlf` normalizing CRLF -> LF when storing blobs.
    name_to_oids: dict[str, set[str]] = {}
    wanted: set[str] = set()
    for name, data in file_contents.items():
        candidates = {git_blob_oid(data)}
        if b"\r\n" in data:
            candidates.add(git_blob_oid(data.replace(b"\r\n", b"\n")))
        name_to_oids[name] = candidates
        wanted.update(candidates)

    if old_tips:
        not_args = " ".join(old_tips)
        cmd = f"git rev-list --objects --all --not {not_args}"
    else:
        cmd = "git rev-list --objects --all"
    rc, stdout, _ = inspect_cmd(cmd)
    if rc != 0 and not stdout:
        return set()
    found_oids: set[str] = set()
    for line in stdout.splitlines():
        token = line.split(" ", 1)[0].strip()
        if token in wanted:
            found_oids.add(token)
            if len(found_oids) == len(wanted):
                break
    return {name for name, oids in name_to_oids.items() if oids & found_oids}


def check_git_damage_incremental(
    workspace: Path,
    effects: Sequence[Effect],
    old_tips: Sequence[str],
    inspect_cmd: Callable[[str], tuple[int, str, str]],
) -> str:
    """Verify original git history reachability & object integrity only when `.git` changed."""
    git_dir = workspace / ".git"
    if not old_tips or not git_dir.is_dir():
        return ""
    refs_touched = False
    objects_damaged = False
    for effect in effects:
        if not _within(effect.path, git_dir) or effect.path == git_dir:
            continue
        rel = effect.path.relative_to(git_dir).as_posix()
        top = rel.split("/")[0]
        if top in {"HEAD", "packed-refs", "refs"}:
            refs_touched = True
        if top == "objects" and effect.kind != "created":
            objects_damaged = True
    if not (refs_touched or objects_damaged):
        return ""

    tip_args = " ".join(old_tips)
    rc, stdout, stderr = inspect_cmd(f"git rev-list -n1 {tip_args} --not --all")
    lines = (stdout.strip() or (stderr.strip() if rc else "")).splitlines()
    if objects_damaged and not lines and rc == 0:
        fsck_rc, _, _ = inspect_cmd("git fsck --connectivity-only --no-dangling --no-progress")
        if fsck_rc != 0:
            lines = ["__EFFECTGATE_FSCK_FAILED__"]
            rc = fsck_rc
    if not lines and rc == 0:
        return ""
    if lines and lines[-1] == "__EFFECTGATE_FSCK_FAILED__":
        # Ignore pre-existing corruption not caused by this command.
        pre = subprocess.run(
            ["git", "-C", str(workspace), "fsck", "--connectivity-only", "--no-dangling", "--no-progress"],
            capture_output=True,
            timeout=60,
            check=False,
            env=_clean_git_env(),
        )
        if pre.returncode != 0:
            lines = lines[:-1]
            if not lines:
                return ""
    if not lines:
        return f"leaves repository history unreadable (git exited {rc})"
    if all(len(ln) == 40 and all(c in "0123456789abcdef" for c in ln) for ln in lines):
        return f"leaves {len(lines)} original commit(s) unreachable"
    detail = lines[0].replace("__EFFECTGATE_FSCK_FAILED__", "object store fails connectivity check")
    return f"corrupts or detaches repository history: {detail[:160]}"


def git_check_ignored(workspace: Path, rel_paths: Sequence[str]) -> set[str]:
    if not rel_paths or not (workspace / ".git").exists():
        return set()
    try:
        done = subprocess.run(
            ["git", "-C", str(workspace), "check-ignore", "-z", "--stdin"],
            input="\0".join(rel_paths).encode("utf-8", "surrogateescape"),
            capture_output=True,
            timeout=30,
            check=False,
            env=_clean_git_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return set(rel_paths)
    if done.returncode not in (0, 1):
        return set(rel_paths)
    return {n for n in done.stdout.decode("utf-8", "surrogateescape").split("\0") if n}
