"""macOS APFS Copy-on-Write (`cp -cR` / clonefile) transaction backend.

Uses the same pre-command `_base_index` diffing and external-conflict checking
as `ShadowSnapshotSession` so concurrent IDE edits during command execution are
never misclassified as command mutations or overwritten.
"""
from __future__ import annotations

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
from .snapshot import (
    EntryFingerprint,
    diff_index_against_shadow,
    fingerprint_entry,
    index_directory,
)


class MacOSAPFSSession(TransactionSession):
    backend_name = "macos_apfs"
    # APFS clonefile provides CoW workspace staging, not OS-level Seatbelt/namespace confinement.
    is_pre_exec_isolated = False

    def __init__(self, *, workspace: Path, scratch: Path, config: PolicyConfig) -> None:
        self.workspace = workspace.resolve()
        self.config = config
        scratch.mkdir(parents=True, exist_ok=True)
        self._root: Path | None = Path(tempfile.mkdtemp(prefix="eg-apfs-", dir=scratch))
        self.shadow = self._root / "ws"
        done = subprocess.run(["cp", "-cR", str(self.workspace), str(self.shadow)], capture_output=True, check=False)
        if done.returncode != 0:
            shutil.rmtree(self._root, ignore_errors=True)
            raise RuntimeError(f"APFS clonefile failed: {done.stderr.decode('utf-8', 'replace').strip()}")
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
        rel_cwd = cwd.resolve().relative_to(self.workspace) if cwd.resolve() != self.workspace else Path(".")
        exec_cwd = self.shadow / rel_cwd
        started = time.perf_counter()
        try:
            done = subprocess.run(
                ["/bin/bash", "-c", command],
                cwd=exec_cwd,
                env=dict(env if env is not None else os.environ),
                capture_output=True,
                timeout=timeout,
                check=False,
                stdin=subprocess.DEVNULL,
            )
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
            done = subprocess.run(
                ["/bin/bash", "-c", command],
                cwd=self.shadow,
                env=dict(env if env is not None else os.environ),
                capture_output=True,
                timeout=timeout,
                check=False,
                stdin=subprocess.DEVNULL,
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
        conflicts: list[Path] = []
        for e in effects:
            if e.path == self.workspace or self.workspace not in e.path.parents:
                continue
            rel = e.path.relative_to(self.workspace).as_posix()
            expected = self._base_index.get(rel)
            actual = fingerprint_entry(e.path)
            if (expected is None) != (actual is None):
                conflicts.append(e.path)
            elif expected is not None and actual is not None:
                if expected.kind != actual.kind or (
                    expected.kind == "file" and expected.sha256 != actual.sha256
                ):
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
    def from_serialized(cls, state: dict, config: PolicyConfig) -> MacOSAPFSSession:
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


class MacOSAPFSBackend(TransactionBackend):
    name = "macos_apfs"
    # Honest boundary: no Seatbelt or network namespace confinement on macOS yet.
    is_pre_exec_isolated = False

    def is_available(self, scratch: Path) -> tuple[bool, str]:
        if sys.platform != "darwin":
            return False, f"requires macOS (current: {sys.platform})"
        try:
            scratch.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="eg-apfs-probe-", dir=scratch) as probe:
                src = Path(probe) / "a"
                src.mkdir()
                (src / "f").write_text("ok", encoding="utf-8")
                dst = Path(probe) / "b"
                done = subprocess.run(["cp", "-cR", str(src), str(dst)], capture_output=True, check=False)
                if done.returncode == 0 and (dst / "f").exists():
                    return True, "macOS APFS clonefile CoW ready"
                return False, f"APFS clonefile unsupported on volume: {done.stderr.decode('utf-8', 'replace').strip()}"
        except OSError as exc:
            return False, f"APFS probe error: {exc}"

    def create_session(
        self,
        *,
        workspace: Path,
        scratch: Path,
        config: PolicyConfig,
        session_cache_dir: Path | None = None,
        private_tmp: Path | None = None,
        writable_grants: Sequence[Path] = (),
    ) -> MacOSAPFSSession:
        return MacOSAPFSSession(workspace=workspace, scratch=scratch, config=config)
