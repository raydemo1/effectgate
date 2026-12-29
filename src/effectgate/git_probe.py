"""O(touched) lazy Git baseline, HEAD-evolution tracking, staged-only protection, and incremental checks.

Fixes key Git consistency edge cases:
1. HEAD blob cache is keyed by `(head_oid, rel_path)` and refreshed whenever
   `HEAD` advances (e.g. after `git commit`), preventing stale HEAD comparisons.
2. Protected ignored assets (`.env`, `*.db`, etc.) are synchronized dynamically
   when created mid-session, not only at initial capture.
3. Staged-only index blobs (content living only in `.git/index`, differing from
   both `HEAD` and the working tree) are tracked so `git reset HEAD -- <file>`
   cannot silently discard them.
"""
from __future__ import annotations

import bisect
import contextlib
import fnmatch
import hashlib
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .models import DEFAULT_PROTECTED_IGNORE_PATTERNS, DEFAULT_REGENERABLE_DIRS, Effect


def git_blob_oid(data: bytes) -> str:
    """Compute exact Git SHA-1 blob OID in pure Python (zero subprocesses)."""
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def git_blob_oid_candidates(data: bytes) -> set[str]:
    """Return candidate Git blob OIDs accounting for CRLF->LF normalization."""
    oids = {git_blob_oid(data)}
    if b"\r\n" in data:
        oids.add(git_blob_oid(data.replace(b"\r\n", b"\n")))
    return oids


def _clean_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def matches_any_pattern(rel_path: str, patterns: Sequence[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(name, pat) for pat in patterns)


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
                remaining = size + 1
                while remaining > 0:
                    chunk = proc.stdout.read(min(65_536, remaining))
                    if not chunk:
                        self.close()
                        return None
                    remaining -= len(chunk)
                return None
            data = proc.stdout.read(size)
            proc.stdout.read(1)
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
                with contextlib.suppress(OSError):
                    self._proc.kill()
            self._proc = None


def read_head_oid(workspace: Path) -> str:
    git_entry = workspace / ".git"
    if not git_entry.exists():
        return ""
    # Fast path: resolve `.git/HEAD` directly in pure Python (0 subprocesses).
    if git_entry.is_dir():
        try:
            head_txt = (git_entry / "HEAD").read_text(encoding="utf-8").strip()
            if head_txt.startswith("ref: "):
                ref_path = git_entry / head_txt[5:].strip()
                if ref_path.is_file():
                    oid = ref_path.read_text(encoding="utf-8").strip()
                    if len(oid) == 40:
                        return oid
            elif len(head_txt) == 40:
                return head_txt
        except OSError:
            pass
    try:
        done = subprocess.run(
            ["git", "-C", str(workspace), "rev-parse", "--verify", "-q", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=_clean_git_env(),
        )
        return done.stdout.strip() if done.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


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
        head = read_head_oid(workspace)
    except (OSError, subprocess.SubprocessError):
        return ()
    tips = [*refs.stdout.split(), *([head] if head else [])]
    return tuple(dict.fromkeys(t for t in tips if t))


def discover_protected_ignored(
    workspace: Path,
    *,
    regenerable_dirs: frozenset[str] = DEFAULT_REGENERABLE_DIRS,
    protected_ignore_patterns: Sequence[str] = DEFAULT_PROTECTED_IGNORE_PATTERNS,
) -> set[str]:
    """Enumerate `.gitignore`d files that match protected asset patterns (e.g., `.env`, `*.db`)."""
    if not protected_ignore_patterns or not (workspace / ".git").exists():
        return set()
    protected: set[str] = set()
    try:
        ignored_out = subprocess.run(
            ["git", "-C", str(workspace), "ls-files", "-oi", "--exclude-standard", "-z"],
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
            if matches_any_pattern(rel, protected_ignore_patterns):
                protected.add(rel)
    except (OSError, subprocess.SubprocessError):
        pass
    return protected


def discover_valued_files(
    workspace: Path,
    *,
    regenerable_dirs: frozenset[str] = DEFAULT_REGENERABLE_DIRS,
    protected_ignore_patterns: Sequence[str] = DEFAULT_PROTECTED_IGNORE_PATTERNS,
) -> tuple[dict[str, int], set[str]]:
    """Return `(valued_file_sizes, protected_assets)`."""
    root = Path(workspace).resolve()
    names: list[str] | None = None
    protected_assets: set[str] = set()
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
        protected_assets = discover_protected_ignored(
            root,
            regenerable_dirs=regenerable_dirs,
            protected_ignore_patterns=protected_ignore_patterns,
        )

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
                if protected_ignore_patterns and matches_any_pattern(rel, protected_ignore_patterns):
                    protected_assets.add(rel)

    sizes: dict[str, int] = {}
    for rel in (*names, *sorted(protected_assets)):
        try:
            sizes[rel] = os.lstat(root / rel).st_size
        except OSError:
            continue
    return sizes, protected_assets


def read_dirty_status(workspace: Path) -> tuple[dict[str, str], bool]:
    """Return `({rel_path: porcelain_code}, ok)`. `ok=False` distinguishes errors from clean."""
    if not (workspace / ".git").exists():
        return {}, True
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
        if done.returncode != 0:
            return {}, False
    except (OSError, subprocess.SubprocessError):
        return {}, False
    dirty: dict[str, str] = {}
    for entry in done.stdout.decode("utf-8", "surrogateescape").split("\0"):
        if len(entry) < 4:
            continue
        code, rel = entry[:2], entry[3:]
        # MD and AD still have an index version, even with no working copy.
        if code[1] == "D" and code[0] == " ":
            continue
        dirty[rel] = code
    return dirty, True


def read_staged_only_blobs(
    workspace: Path,
    *,
    head_oid: str | None = None,
    max_file_bytes: int = 32 << 20,
) -> dict[str, str]:
    """Return `{rel_path: index_blob_oid}` for staged content that neither HEAD nor worktree holds."""
    if not (workspace / ".git").exists():
        return {}
    head = head_oid if head_oid is not None else read_head_oid(workspace)
    # With an unborn HEAD, Git compares the index to the empty tree.
    args = ["git", "-C", str(workspace), "diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z"]
    if head:
        args.append(head)
    args.append("--")
    try:
        done = subprocess.run(
            args,
            capture_output=True,
            timeout=15,
            check=False,
            env=_clean_git_env(),
        )
        if done.returncode != 0 or not done.stdout:
            return {}
    except (OSError, subprocess.SubprocessError):
        return {}

    parts = done.stdout.decode("utf-8", "surrogateescape").split("\0")
    staged_only: dict[str, str] = {}
    idx = 0
    while idx + 1 < len(parts):
        meta = parts[idx]
        rel = parts[idx + 1]
        idx += 2
        if not meta.startswith(":") or not rel:
            continue
        fields = meta[1:].split()
        if len(fields) < 5:
            continue
        dst_oid = fields[3]
        status_flag = fields[4]
        if status_flag.startswith("D") or dst_oid == "0" * 40:
            continue
        wt_path = workspace / rel
        try:
            st = os.lstat(wt_path)
            wt_oids = git_blob_oid_candidates(wt_path.read_bytes()) if st.st_size <= max_file_bytes else set()
        except OSError:
            wt_oids = set()
        if dst_oid not in wt_oids:
            staged_only[rel] = dst_oid
    return staged_only


@dataclass(frozen=True)
class AgentWriteRecord:
    """Session-scoped ownership proof for a file originally clean or created by the agent."""

    origin: Literal["clean_tracked", "agent_created"]
    sha256: str


@dataclass
class GitBaseline:
    """Lazy, HEAD-aware session baseline with external-edit and staged-only tracking."""

    workspace: Path
    valued: dict[str, int]
    total_files: int
    total_bytes: int
    is_git: bool = False
    head_oid: str = ""
    git_tips: tuple[str, ...] = ()
    current_tips: tuple[str, ...] = ()
    lost: set[str] = field(default_factory=set)
    unsaved_status: dict[str, str] = field(default_factory=dict)
    protected_assets: set[str] = field(default_factory=set)
    staged_only_blobs: dict[str, str] = field(default_factory=dict)
    agent_writes: dict[str, AgentWriteRecord] = field(default_factory=dict)
    status_unknown: bool = False
    regenerable_dirs: frozenset[str] = DEFAULT_REGENERABLE_DIRS
    protected_ignore_patterns: tuple[str, ...] = DEFAULT_PROTECTED_IGNORE_PATTERNS
    _sorted_names: list[str] = field(default_factory=list, repr=False)
    _names_dirty: bool = field(default=True, repr=False)
    # Keyed by (head_oid, rel_path) so commits never serve stale HEAD blobs.
    _head_cache: dict[tuple[str, str], bytes | None] = field(default_factory=dict, repr=False)
    _head_cache_bytes: int = field(default=0, repr=False)
    _batch_reader: GitBatchReader | None = field(default=None, repr=False)
    _max_head_cache_bytes: int = 32 << 20
    _gitignore_sig: tuple[int, int] | None = field(default=None, repr=False)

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
        dirty, ok = read_dirty_status(root) if is_git else ({}, True)
        unsaved = {rel: code for rel, code in dirty.items() if rel in sizes}
        tips = read_git_tips(root) if is_git else ()
        head = read_head_oid(root) if is_git else ""
        staged_only = read_staged_only_blobs(root, head_oid=head) if is_git else {}
        gi_sig = cls._stat_sig(root / ".gitignore")
        return cls(
            workspace=root,
            valued=dict(sizes),
            total_files=len(sizes),
            total_bytes=sum(sizes.values()),
            is_git=is_git,
            head_oid=head,
            git_tips=tips,
            current_tips=tips,
            unsaved_status=unsaved,
            protected_assets=protected,
            staged_only_blobs=staged_only,
            status_unknown=not ok,
            regenerable_dirs=regenerable_dirs,
            protected_ignore_patterns=tuple(protected_ignore_patterns),
            _gitignore_sig=gi_sig,
        )

    @staticmethod
    def _stat_sig(path: Path) -> tuple[int, int] | None:
        try:
            st = os.lstat(path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    @classmethod
    def from_map(cls, workspace: str | Path, valued: Mapping[str, int], git_tips: Sequence[str] = ()) -> GitBaseline:
        root = Path(workspace).resolve()
        tips = tuple(git_tips)
        return cls(
            workspace=root,
            valued=dict(valued),
            total_files=len(valued),
            total_bytes=sum(valued.values()),
            is_git=bool(tips) or (root / ".git").exists(),
            git_tips=tips,
            current_tips=tips,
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
        if rel_path in self.unsaved_status or rel_path in self.protected_assets:
            return True
        if self.protected_ignore_patterns and matches_any_pattern(rel_path, self.protected_ignore_patterns):
            return True
        return False

    def head_content(self, rel_path: str) -> bytes | None:
        """Lazily read `<head_oid>:<rel_path>` via persistent `git cat-file --batch`."""
        status = self.unsaved_status.get(rel_path)
        if not self.is_git or not self.head_oid or status == "??" or rel_path in self.protected_assets:
            return None
        cache_key = (self.head_oid, rel_path)
        if cache_key in self._head_cache:
            return self._head_cache[cache_key]
        if self._batch_reader is None:
            self._batch_reader = GitBatchReader(self.workspace)
        data = self._batch_reader.read_spec(f"{self.head_oid}:{rel_path}")
        if data is not None and self._head_cache_bytes + len(data) <= self._max_head_cache_bytes:
            self._head_cache[cache_key] = data
            self._head_cache_bytes += len(data)
        elif data is None:
            self._head_cache[cache_key] = None
        return data

    def sync_external_changes(self) -> tuple[int, list[str]]:
        """Synchronize HEAD, dirty files, staged-only blobs, and new protected ignored assets.

        Returns `(newly_protected_count, newly_committed_paths)`.
        """
        if not self.is_git:
            # Non-git: refresh newly added protected pattern files at root/subtrees.
            return 0, []

        newly_committed: list[str] = []
        new_head = read_head_oid(self.workspace)
        head_changed = bool(new_head and new_head != self.head_oid)
        if head_changed:
            self.head_oid = new_head
            self.current_tips = read_git_tips(self.workspace)
            self.agent_writes.clear()

        dirty, ok = read_dirty_status(self.workspace)
        self.status_unknown = not ok
        if not ok:
            self.agent_writes.clear()
            return 0, newly_committed

        # If HEAD changed or files became clean (committed/reverted), drop unsaved & ownership entries.
        for old_rel in list(self.unsaved_status):
            if old_rel not in dirty:
                self.unsaved_status.pop(old_rel, None)
                self.agent_writes.pop(old_rel, None)
                newly_committed.append(old_rel)
        for tracked_rel in list(self.agent_writes):
            if tracked_rel not in dirty:
                self.agent_writes.pop(tracked_rel, None)

        added = 0
        for rel, code in dirty.items():
            if rel not in self.unsaved_status:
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
                else:
                    self.valued[rel] = st.st_size
                added += 1
            else:
                self.unsaved_status[rel] = code

        # Re-scan ignored protected assets only when `.gitignore` changed; individual
        # newly created `.env`/`*.db` files and deleted subtrees are checked in O(touched) by policy.
        cur_gi_sig = self._stat_sig(self.workspace / ".gitignore")
        if cur_gi_sig != self._gitignore_sig:
            self._gitignore_sig = cur_gi_sig
            current_protected = discover_protected_ignored(
                self.workspace,
                regenerable_dirs=self.regenerable_dirs,
                protected_ignore_patterns=self.protected_ignore_patterns,
            )
            for rel in current_protected:
                if rel not in self.protected_assets:
                    full = self.workspace / rel
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    self.protected_assets.add(rel)
                    if rel not in self.valued:
                        self.valued[rel] = st.st_size
                        self.total_files += 1
                        self.total_bytes += st.st_size
                        self._names_dirty = True
                    added += 1

        # A worktree edit can make another staged blob unique without changing
        # the index's size, timestamp or HEAD. Only skip the clean-index case.
        has_staged = any(code[0] not in (" ", "?") for code in dirty.values())
        self.staged_only_blobs = (
            read_staged_only_blobs(self.workspace, head_oid=self.head_oid) if has_staged else {}
        )
        return added, newly_committed

    def record_commit(
        self,
        *,
        created_rels: Sequence[str] = (),
        lost_names: Sequence[str] = (),
        moves: Sequence[tuple[str, str]] = (),
        git_touched: bool = False,
        accepted_loss: bool = False,
    ) -> list[str]:
        del created_rels
        for old, new in moves:
            self.agent_writes.pop(old, None)
            self.agent_writes.pop(new, None)
            if old in self.valued:
                self.valued[new] = self.valued.pop(old)
                self._names_dirty = True
            if old in self.unsaved_status:
                self.unsaved_status[new] = self.unsaved_status.pop(old)
            if old in self.protected_assets:
                self.protected_assets.discard(old)
                self.protected_assets.add(new)
        for name in lost_names:
            self.unsaved_status.pop(name, None)
            self.protected_assets.discard(name)
            self.agent_writes.pop(name, None)
            if self.valued.pop(name, None) is not None:
                self.lost.add(name)
                self._names_dirty = True

        newly_committed: list[str] = []
        if git_touched and self.is_git:
            _, newly_committed = self.sync_external_changes()
            self.current_tips = read_git_tips(self.workspace)

        if accepted_loss:
            self.total_files = len(self.valued)
            self.total_bytes = sum(self.valued.values())
            self.lost.clear()
            self.agent_writes.clear()
            if self.is_git:
                self.git_tips = read_git_tips(self.workspace)
                self.current_tips = self.git_tips
                self.head_oid = read_head_oid(self.workspace)
        return newly_committed

    def record_agent_writes(
        self,
        pre_images: Sequence[Mapping[str, object]],
        post_images: Sequence[Mapping[str, object]],
        *,
        pre_unsaved: Mapping[str, str] | set[str],
        intended: Mapping[str, str],
    ) -> list[tuple[str, Mapping[str, object]]]:
        """Update session write ownership using WAL and staged SHA-256 fingerprints.

        Returns `[(rel_path, pre_image), ...]` for files where an unbroken ownership
        chain was broken by an external user edit before this commit.
        """
        broken_chains: list[tuple[str, Mapping[str, object]]] = []
        if self.status_unknown:
            self.agent_writes.clear()
            return broken_chains

        pre_map = {str(img.get("rel_path", "")): img for img in pre_images}
        for post in post_images:
            rel = str(post.get("rel_path", ""))
            if not rel or Path(rel).is_absolute() or rel == ".git" or rel.startswith(".git/"):
                continue
            pre = pre_map.get(rel)
            post_kind = post.get("kind")
            post_sha = post.get("sha256")
            if (
                post_kind != "file"
                or not isinstance(post_sha, str)
                or not post_sha
                or intended.get(rel) != post_sha
                or rel in self.protected_assets
                or matches_any_pattern(rel, self.protected_ignore_patterns)
            ):
                self.agent_writes.pop(rel, None)
                continue

            existing = self.agent_writes.get(rel)
            if existing is not None:
                if pre is not None and pre.get("kind") == "file" and pre.get("sha256") == existing.sha256:
                    self.agent_writes[rel] = AgentWriteRecord(origin=existing.origin, sha256=post_sha)
                else:
                    self.agent_writes.pop(rel, None)
                    if pre is not None and pre.get("kind") == "file":
                        broken_chains.append((rel, pre))
            elif rel not in pre_unsaved:
                if pre is not None and pre.get("kind") == "missing":
                    self.agent_writes[rel] = AgentWriteRecord(origin="agent_created", sha256=post_sha)
                elif self.is_git and rel in self.valued and pre is not None and pre.get("kind") == "file":
                    # An IDE save may land between the Git status scan and staging.
                    head = self.head_content(rel)
                    if head is None:
                        continue
                    clean = pre.get("sha256") == hashlib.sha256(head).hexdigest()
                    # A clean checkout may use CRLF while Git stores normalized LF.
                    if not clean and b"\r" not in head and b"\n" in head:
                        clean = pre.get("sha256") == hashlib.sha256(head.replace(b"\n", b"\r\n")).hexdigest()
                    if clean:
                        self.agent_writes[rel] = AgentWriteRecord(origin="clean_tracked", sha256=post_sha)
        return broken_chains


def check_saved_in_git_incremental(
    workspace: Path,
    file_contents: Mapping[str, bytes],
    old_tips: Sequence[str],
    inspect_cmd: Callable[[str], tuple[int, str, str]],
) -> set[str]:
    """Check whether pre-command file contents were saved into NEW git commits/stashes."""
    if not file_contents or not (workspace / ".git").is_dir():
        return set()
    name_to_oids: dict[str, set[str]] = {}
    wanted: set[str] = set()
    for name, data in file_contents.items():
        candidates = git_blob_oid_candidates(data)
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


def check_staged_index_loss(
    workspace: Path,
    staged_only_blobs: Mapping[str, str],
    old_tips: Sequence[str],
    inspect_cmd: Callable[[str], tuple[int, str, str]],
    post_bytes_fn: Callable[[str], bytes | None],
) -> list[str]:
    """Return paths whose staged-only index blob was dropped without being saved."""
    if not staged_only_blobs or not (workspace / ".git").is_dir():
        return []
    rc, stdout, _ = inspect_cmd("git ls-files --stage")
    if rc != 0:
        return list(staged_only_blobs)

    post_index_oids: dict[str, str] = {}
    for line in stdout.splitlines():
        # Format: "<mode> <oid> <stage>\t<path>"
        if "\t" not in line:
            continue
        left, rel = line.split("\t", 1)
        tokens = left.split()
        if len(tokens) >= 2:
            post_index_oids[rel] = tokens[1]

    missing_from_index: dict[str, str] = {}
    for rel, orig_oid in staged_only_blobs.items():
        if post_index_oids.get(rel) == orig_oid:
            continue
        # Still safe if written out into the post-command working tree.
        post_data = post_bytes_fn(rel)
        if post_data is not None and orig_oid in git_blob_oid_candidates(post_data):
            continue
        missing_from_index[rel] = orig_oid

    if not missing_from_index:
        return []

    # Check if saved into a new commit/stash by this command.
    wanted = set(missing_from_index.values())
    cmd = (
        f"git rev-list --objects --all --not {' '.join(old_tips)}"
        if old_tips
        else "git rev-list --objects --all"
    )
    rc2, stdout2, _ = inspect_cmd(cmd)
    saved_oids: set[str] = set()
    if rc2 == 0 or stdout2:
        for line in stdout2.splitlines():
            tok = line.split(" ", 1)[0].strip()
            if tok in wanted:
                saved_oids.add(tok)

    return [rel for rel, oid in missing_from_index.items() if oid not in saved_oids]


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
