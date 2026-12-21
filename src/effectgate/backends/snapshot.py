"""Cross-platform Shadow-Copy / Snapshot Transaction Backend (Windows & fallback).

Works on every OS (Windows, macOS, Linux containers without userns):
- Copies workspace into an isolated shadow directory (pre-exec isolation on the
  workspace itself!), runs the command inside the shadow workspace, extracts the
  exact diff, evaluates the full EffectPolicy v2, and applies approved changes
  atomically back through the CAS Undo WAL.
- Note: Unlike Linux bubblewrap (`linux_overlay`), this backend does NOT provide
  OS-level mount/network namespace containment against paths outside the workspace.
  It is explicitly marked `is_pre_exec_isolated=False` so callers and audit logs
  never overclaim host containment on platforms without kernel namespaces.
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
from pathlib import Path

from ..models import Effect, PolicyConfig
from .base import BackendRun, TransactionBackend, TransactionSession

_CHUNK = 65_536


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _same_file(a: Path, b: Path) -> bool:
    sta, stb = os.lstat(a), os.lstat(b)
    if stat.S_IFMT(sta.st_mode) != stat.S_IFMT(stb.st_mode):
        return False
    if stat.S_ISLNK(sta.st_mode):
        return os.readlink(a) == os.readlink(b)
    if stat.S_ISREG(sta.st_mode):
        if sta.st_size != stb.st_size:
            return False
        return _file_sha256(a) == _file_sha256(b)
    return True


def diff_directories(
    original: Path,
    shadow: Path,
    *,
    ignore_dirs: Sequence[str] = (".effectgate",),
    early_stop_count: int = 256,
) -> tuple[Effect, ...]:
    """Compute Effect list turning `original` into `shadow`."""
    found: list[Effect] = []
    ignore_set = set(ignore_dirs)

    def _count_tree(p: Path) -> tuple[int, int]:
        st = os.lstat(p)
        if not stat.S_ISDIR(st.st_mode):
            return 1, st.st_size if stat.S_ISREG(st.st_mode) else 0
        files = size = 0
        for dp, _, fns in os.walk(p):
            for fn in fns:
                files += 1
                try:
                    cst = os.lstat(os.path.join(dp, fn))
                    if stat.S_ISREG(cst.st_mode):
                        size += cst.st_size
                except OSError:
                    pass
                if files >= early_stop_count:
                    return early_stop_count, size
        return files, size

    def _walk(orig_dir: Path, shad_dir: Path) -> None:
        orig_entries = {e.name: e for e in os.scandir(orig_dir) if e.name not in ignore_set}
        shad_entries = {e.name: e for e in os.scandir(shad_dir) if e.name not in ignore_set}

        for name, oe in orig_entries.items():
            op = orig_dir / name
            if name not in shad_entries:
                ost = oe.stat(follow_symlinks=False)
                files, size = _count_tree(op)
                found.append(Effect(op, "deleted", stat.S_ISDIR(ost.st_mode), files, size))
                continue
            se = shad_entries[name]
            sp = shad_dir / name
            ost = oe.stat(follow_symlinks=False)
            sst = se.stat(follow_symlinks=False)
            if stat.S_ISDIR(ost.st_mode) and stat.S_ISDIR(sst.st_mode):
                _walk(op, sp)
            elif stat.S_ISDIR(ost.st_mode) != stat.S_ISDIR(sst.st_mode):
                files, size = _count_tree(op)
                found.append(Effect(op, "modified", stat.S_ISDIR(sst.st_mode), files, size))
            elif not _same_file(op, sp):
                shrink = ost.st_size - sst.st_size if stat.S_ISREG(sst.st_mode) else ost.st_size
                found.append(Effect(op, "modified", False, 1, max(0, shrink)))

        for name, se in shad_entries.items():
            if name in orig_entries:
                continue
            op = orig_dir / name
            sp = shad_dir / name
            sst = se.stat(follow_symlinks=False)
            if stat.S_ISDIR(sst.st_mode):
                files, _ = _count_tree(sp)
                found.append(Effect(op, "created", True, files, 0))
            else:
                found.append(Effect(op, "created", False, 1, 0))

    _walk(original, shadow)
    return tuple(found)


def _run_shell(
    command: str,
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float | None,
) -> subprocess.CompletedProcess[bytes]:
    if sys.platform == "win32":
        # Passing a list to `cmd /c` causes subprocess.list2cmdline to backslash-escape
        # embedded quotes, breaking `python -c "..."`. `shell=True` hands `command` verbatim.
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
        return {n for n in names if n in {".effectgate", "__pycache__"}}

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
        # Ensure `python` inside commands resolves to the active interpreter first.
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

    def extract_effects(self, *, early_stop_count: int = 256) -> tuple[Effect, ...]:
        return diff_directories(
            self.workspace,
            self.shadow,
            ignore_dirs=(".effectgate", "__pycache__"),
            early_stop_count=early_stop_count,
        )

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
        effects = self.extract_effects(early_stop_count=100_000)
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
