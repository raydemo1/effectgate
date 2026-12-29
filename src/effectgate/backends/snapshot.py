"""Cross-platform Shadow-Copy Transaction Backend (Windows & fallback).

Hardening fix against concurrent IDE edits:
- Immediately after copying the workspace into `shadow`, captures an immutable
  pre-command fingerprint index (`_base_index`) of `shadow`.
- `extract_effects()` diffs `_base_index` vs post-command `shadow` (NEVER
  comparing `shadow` against the live `workspace`), so IDE edits made during
  command execution are never seen as reverse mutations!
- `check_external_conflicts()` verifies each path in the write plan against
  `_base_index` right before apply, holding on concurrent edits to the same path.
- `apply()` writes strictly the planned effects (never re-scans the workspace).
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..models import Effect, PolicyConfig
from .base import BackendRun, TransactionBackend, TransactionSession

_CHUNK = 65_536
_IGNORE_DIRS = frozenset({
    ".effectgate",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "target",
    ".tox",
    ".nox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    ".eggs",
})


@dataclass(frozen=True)
class EntryFingerprint:
    kind: str  # "file" | "dir" | "symlink"
    size: int = 0
    mode: int = 0
    sha256: str = ""
    link_target: str = ""


    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "size": self.size,
            "mode": self.mode,
            "sha256": self.sha256,
            "link_target": self.link_target,
        }

    @classmethod
    def from_dict(cls, data: dict) -> EntryFingerprint:
        return cls(
            kind=str(data["kind"]),
            size=int(data.get("size", 0)),
            mode=int(data.get("mode", 0)),
            sha256=str(data.get("sha256", "")),
            link_target=str(data.get("link_target", "")),
        )


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def fingerprint_entry(path: Path) -> EntryFingerprint | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        return EntryFingerprint("symlink", 0, mode, link_target=os.readlink(path))
    if stat.S_ISDIR(st.st_mode):
        return EntryFingerprint("dir", 0, mode)
    if stat.S_ISREG(st.st_mode):
        return EntryFingerprint("file", st.st_size, mode, sha256=_file_sha256(path))
    return None


def index_directory(root: Path, *, ignore_dirs: frozenset[str] = _IGNORE_DIRS) -> dict[str, EntryFingerprint]:
    """Build an immutable `{rel_posix: EntryFingerprint}` snapshot of `root`."""
    index: dict[str, EntryFingerprint] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ignore_dirs]
        rel_dir = os.path.relpath(dirpath, root)
        prefix = "" if rel_dir == "." else rel_dir.replace("\\", "/") + "/"
        for d in dirnames:
            full = Path(dirpath) / d
            fp = fingerprint_entry(full)
            if fp is not None:
                index[prefix + d] = fp
        for fn in filenames:
            full = Path(dirpath) / fn
            fp = fingerprint_entry(full)
            if fp is not None:
                index[prefix + fn] = fp
    return index


def diff_index_against_shadow(
    workspace: Path,
    base_index: dict[str, EntryFingerprint],
    shadow: Path,
    *,
    ignore_dirs: frozenset[str] = _IGNORE_DIRS,
) -> tuple[Effect, ...]:
    """Compute exact Effects between frozen pre-command `base_index` and post-command `shadow`."""
    post_index = index_directory(shadow, ignore_dirs=ignore_dirs)
    found: list[Effect] = []

    # 1. Deleted entries (collapse child deletions when parent dir was deleted).
    deleted_dirs: set[str] = set()
    for rel in sorted(base_index):
        if rel in post_index:
            continue
        if any(rel.startswith(d + "/") for d in deleted_dirs):
            continue
        bfp = base_index[rel]
        if bfp.kind == "dir":
            deleted_dirs.add(rel)
            children = [v for k, v in base_index.items() if k.startswith(rel + "/") and v.kind != "dir"]
            found.append(
                Effect(
                    workspace / rel,
                    "deleted",
                    is_dir=True,
                    files=len(children),
                    lost_bytes=sum(c.size for c in children),
                )
            )
        else:
            found.append(Effect(workspace / rel, "deleted", is_dir=False, files=1, lost_bytes=bfp.size))

    # 2. Created entries (collapse newly created subdirectories).
    created_dirs: set[str] = set()
    for rel in sorted(post_index):
        if rel in base_index:
            continue
        if any(rel.startswith(d + "/") for d in created_dirs):
            continue
        pfp = post_index[rel]
        if pfp.kind == "dir":
            created_dirs.add(rel)
            children = [v for k, v in post_index.items() if k.startswith(rel + "/") and v.kind != "dir"]
            found.append(Effect(workspace / rel, "created", is_dir=True, files=len(children), lost_bytes=0))
        else:
            found.append(Effect(workspace / rel, "created", is_dir=False, files=1, lost_bytes=0))

    # 3. Modified entries.
    for rel in sorted(base_index):
        if rel not in post_index:
            continue
        bfp = base_index[rel]
        pfp = post_index[rel]
        if bfp.kind != pfp.kind:
            if bfp.kind == "dir":
                children = [v for k, v in base_index.items() if k.startswith(rel + "/") and v.kind != "dir"]
                found.append(
                    Effect(
                        workspace / rel,
                        "modified",
                        is_dir=False,
                        files=len(children),
                        lost_bytes=sum(c.size for c in children),
                    )
                )
            else:
                found.append(Effect(workspace / rel, "modified", is_dir=(pfp.kind == "dir"), files=1, lost_bytes=bfp.size))
        elif bfp.kind == "file":
            if bfp.sha256 != pfp.sha256 or (sys.platform != "win32" and bfp.mode != pfp.mode):
                shrink = max(0, bfp.size - pfp.size)
                found.append(Effect(workspace / rel, "modified", is_dir=False, files=1, lost_bytes=shrink))
        elif bfp.kind == "symlink":
            if bfp.link_target != pfp.link_target:
                found.append(Effect(workspace / rel, "modified", is_dir=False, files=1, lost_bytes=0))
        elif bfp.kind == "dir" and sys.platform != "win32" and bfp.mode != pfp.mode:
            found.append(Effect(workspace / rel, "modified", is_dir=True, files=0, lost_bytes=0, metadata_only=True))

    return tuple(found)


def _run_shell(
    command: str,
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float | None,
) -> subprocess.CompletedProcess[bytes]:
    if sys.platform == "win32":
        return subprocess.run(
            command,
            shell=True,
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    return subprocess.run(
        ["/bin/bash", "-c", command],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
        stdin=subprocess.DEVNULL,
    )


def _copy_workspace(src: Path, dst: Path) -> None:
    def _ignore(_dirpath: str, names: list[str]) -> set[str]:
        return {n for n in names if n in _IGNORE_DIRS}

    shutil.copytree(src, dst, symlinks=True, ignore=_ignore)


class ShadowSnapshotSession(TransactionSession):
    """Cross-platform workspace-shadowed transaction session (no kernel namespace)."""

    backend_name = "shadow_snapshot"
    is_pre_exec_isolated = False

    def __init__(self, *, workspace: Path, scratch: Path, config: PolicyConfig) -> None:
        self.workspace = workspace.resolve()
        self.config = config
        scratch.mkdir(parents=True, exist_ok=True)
        self._root: Path | None = Path(tempfile.mkdtemp(prefix="eg-shadow-", dir=scratch))
        self.shadow = self._root / "ws"
        _copy_workspace(self.workspace, self.shadow)
        # Immutable pre-command baseline of the shadow copy (immune to concurrent IDE edits).
        self._base_index: dict[str, EntryFingerprint] = index_directory(self.shadow)
        self._planned_effects: tuple[Effect, ...] | None = None

    def run(
        self,
        command: str,
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        read_only: bool = False,
    ) -> BackendRun:
        resolved_cwd = cwd.resolve()
        rel_cwd = resolved_cwd.relative_to(self.workspace) if resolved_cwd != self.workspace else Path(".")
        exec_cwd = self.shadow / rel_cwd
        run_env = dict(env if env is not None else os.environ)
        py_dir = str(Path(sys.executable).resolve().parent)
        cur_path = run_env.get("PATH", "")
        if py_dir and py_dir not in cur_path.split(os.pathsep):
            run_env["PATH"] = py_dir + os.pathsep + cur_path
        started = time.perf_counter()
        try:
            done = _run_shell(command, cwd=exec_cwd, env=run_env, timeout=timeout)
            return BackendRun(
                done.returncode,
                done.stdout.decode("utf-8", errors="replace"),
                done.stderr.decode("utf-8", errors="replace"),
                False,
                (time.perf_counter() - started) * 1000.0,
            )
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else ""
            err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else ""
            return BackendRun(124, out, err, True, (time.perf_counter() - started) * 1000.0)

    def inspect(
        self,
        command: str,
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> tuple[int, str, str]:
        try:
            done = _run_shell(
                command,
                cwd=self.shadow,
                env=dict(env if env is not None else os.environ),
                timeout=timeout,
            )
            return (
                done.returncode,
                done.stdout.decode("utf-8", errors="replace"),
                done.stderr.decode("utf-8", errors="replace"),
            )
        except subprocess.TimeoutExpired:
            return 124, "", "inspect timeout"

    def edit_root(self) -> Path:
        return self.shadow

    def extract_effects(self, *, early_stop_count: int = 256) -> tuple[Effect, ...]:
        self._planned_effects = diff_index_against_shadow(self.workspace, self._base_index, self.shadow)
        return self._planned_effects

    def expand_backup_dirs(self, roots: Sequence[Path]) -> tuple[str, ...]:
        effects = self._planned_effects or ()
        selected = tuple(Path(r).resolve() for r in roots)
        dirs: list[str] = []
        for e in effects:
            if e.is_dir and e.kind == "deleted" and not e.metadata_only:
                if any(e.path == r or r in e.path.parents for r in selected):
                    dirs.append(e.path.relative_to(self.workspace).as_posix())
        return tuple(dict.fromkeys(dirs))

    def check_external_conflicts(self, effects: Sequence[Effect]) -> list[Path]:
        """Detect concurrent IDE edits to any path in `effects` since session start."""
        conflicts: list[Path] = []
        for e in effects:
            if e.path == self.workspace or self.workspace not in e.path.parents:
                continue
            rel = e.path.relative_to(self.workspace).as_posix()
            expected = self._base_index.get(rel)
            actual = fingerprint_entry(e.path)
            if expected is None and actual is not None:
                conflicts.append(e.path)
            elif expected is not None and actual is None:
                conflicts.append(e.path)
            elif expected is not None and actual is not None:
                if expected.kind != actual.kind:
                    conflicts.append(e.path)
                elif expected.kind == "file" and expected.sha256 != actual.sha256:
                    conflicts.append(e.path)
                elif expected.kind == "symlink" and expected.link_target != actual.link_target:
                    conflicts.append(e.path)
        return conflicts

    def staged_path(self, real_path: Path) -> Path | None:
        if real_path == self.workspace or self.workspace in real_path.parents:
            cand = self.shadow / real_path.relative_to(self.workspace)
            return cand if cand.exists() or cand.is_symlink() else None
        return None

    def staged_files(self, real_path: Path) -> Iterator[tuple[Path, Path]]:
        cand = self.staged_path(real_path)
        if cand is None:
            return
        if cand.is_file() and not cand.is_symlink():
            yield real_path, cand
        elif cand.is_dir():
            for dirpath, _, filenames in os.walk(cand):
                for name in filenames:
                    staged = Path(dirpath) / name
                    if stat.S_ISREG(os.lstat(staged).st_mode):
                        yield real_path / staged.relative_to(cand), staged

    def apply(
        self,
        roots: Sequence[Path],
        *,
        keep: bool = False,
        on_step: Callable[[str], None] | None = None,
    ) -> None:
        # Apply strictly the frozen planned effects — never re-scan live workspace.
        effects = self._planned_effects if self._planned_effects is not None else self.extract_effects()
        selected = tuple(Path(r).resolve() for r in roots)
        for effect in effects:
            if not any(effect.path == r or r in effect.path.parents for r in selected):
                continue
            rel = effect.path.relative_to(self.workspace)
            src = self.shadow / rel
            dst = self.workspace / rel
            if on_step:
                on_step(f"apply:{dst}")
            if effect.kind == "deleted":
                if dst.is_dir() and not dst.is_symlink():
                    shutil.rmtree(dst)
                else:
                    dst.unlink(missing_ok=True)
            elif effect.metadata_only and effect.is_dir:
                st = os.lstat(src)
                os.chmod(dst, stat.S_IMODE(st.st_mode))
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                if src.is_symlink():
                    dst.unlink(missing_ok=True)
                    os.symlink(os.readlink(src), dst)
                elif src.is_dir():
                    if dst.exists() and not dst.is_dir():
                        dst.unlink()
                    shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
                else:
                    if dst.is_dir() and not dst.is_symlink():
                        shutil.rmtree(dst)
                    shutil.copy2(src, dst)
        if not keep:
            self.discard()

    def serialize_state(self, held_effects: Sequence[Effect] = ()) -> dict:
        planned = self._planned_effects if self._planned_effects is not None else ()
        touched_rels: set[str] = set()
        for e in (*planned, *held_effects):
            if e.path != self.workspace and self.workspace in e.path.parents:
                touched_rels.add(e.path.relative_to(self.workspace).as_posix())
        base_subset = {
            rel: self._base_index[rel].to_dict()
            for rel in touched_rels
            if rel in self._base_index
        }
        return {
            "backend": self.backend_name,
            "workspace": str(self.workspace),
            "root": str(self._root) if self._root is not None else "",
            "shadow": str(self.shadow),
            "planned_effects": [e.to_dict() for e in planned],
            "base_fingerprints": base_subset,
        }

    @classmethod
    def from_serialized(cls, state: dict, config: PolicyConfig) -> ShadowSnapshotSession:
        sess = cls.__new__(cls)
        sess.workspace = Path(state["workspace"]).resolve()
        sess.config = config
        root_str = state.get("root", "")
        sess._root = Path(root_str) if root_str else None
        sess.shadow = Path(state["shadow"])
        sess._base_index = {
            rel: EntryFingerprint.from_dict(fp)
            for rel, fp in (state.get("base_fingerprints") or {}).items()
        }
        sess._planned_effects = tuple(Effect.from_dict(e) for e in state.get("planned_effects", ()))
        return sess

    def discard(self) -> None:
        if self._root is not None and self._root.exists():
            shutil.rmtree(self._root, ignore_errors=True)
        self._root = None


class ShadowSnapshotBackend(TransactionBackend):
    name = "shadow_snapshot"
    is_pre_exec_isolated = False

    def is_available(self, scratch: Path) -> tuple[bool, str]:
        return True, "cross-platform workspace shadow backend (no OS mount/net namespace)"

    def create_session(
        self,
        *,
        workspace: Path,
        scratch: Path,
        config: PolicyConfig,
        session_cache_dir: Path | None = None,
        private_tmp: Path | None = None,
        writable_grants: Sequence[Path] = (),
    ) -> ShadowSnapshotSession:
        return ShadowSnapshotSession(workspace=workspace, scratch=scratch, config=config)
