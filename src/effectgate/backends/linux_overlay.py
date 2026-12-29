"""Linux bubblewrap + unprivileged overlayfs CoW backend.

Hardening fixes:
1. Opaque directory replacement: `expand_backup_dirs()` reports every opaque or
   replaced directory so WAL backs up the entire subtree before `_apply_tree`
   removes the lower directory.
2. Directory metadata tracking: mode-only changes (`chmod 700 sub`) emit a
   `metadata_only=True` Effect so WAL captures and restores original directory modes.
3. Transactional grants: explicit `writable_grants` are mounted as CoW overlay
   layers (not raw `--bind`), so a `HOLD` verdict keeps granted-directory writes
   staged and untouched on disk.
4. Read-only `/tmp` workspaces: when `read_only=True`, the workspace is mounted
   via `--ro-bind` AFTER `/tmp` masking so workspaces under `/tmp` stay visible.
"""
from __future__ import annotations

import contextlib
import errno
import functools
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
from .snapshot import EntryFingerprint, fingerprint_entry

OPAQUE_XATTRS = ("user.overlay.opaque", "trusted.overlay.opaque")
_OVERLAY_XATTR_PREFIXES = ("user.overlay.", "trusted.overlay.")
_HASH_CHUNK = 65_536


def _is_whiteout(st: os.stat_result) -> bool:
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == 0


def _is_opaque(path: Path) -> bool:
    if not hasattr(os, "getxattr"):
        return False
    for name in OPAQUE_XATTRS:
        try:
            if os.getxattr(path, name, follow_symlinks=False) == b"y":
                return True
        except OSError:
            continue
    return False


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _remove_tree(path: Path) -> None:
    st = _lstat(path)
    if st is None:
        return
    if not stat.S_ISDIR(st.st_mode):
        path.unlink()
        return
    for dirpath, dirnames, _ in os.walk(path):
        for name in dirnames:
            child = os.path.join(dirpath, name)
            if not os.path.islink(child):
                with contextlib.suppress(OSError):
                    os.chmod(child, 0o700)
    shutil.rmtree(path)


def _strip_overlay_xattrs(path: Path) -> None:
    if not hasattr(os, "listxattr"):
        return
    targets = [path]
    if path.is_dir() and not path.is_symlink():
        for dirpath, dirnames, filenames in os.walk(path):
            targets.extend(Path(dirpath) / n for n in (*dirnames, *filenames))
    for target in targets:
        st = _lstat(target)
        if st is None:
            continue
        if _is_whiteout(st):
            target.unlink()
            continue
        if stat.S_ISLNK(st.st_mode):
            continue
        try:
            for name in os.listxattr(target, follow_symlinks=False):
                if name.startswith(_OVERLAY_XATTR_PREFIXES):
                    os.removexattr(target, name, follow_symlinks=False)
        except OSError:
            continue


def _bounded_tree_size(path: Path, cap: int) -> tuple[int, int]:
    st = _lstat(path)
    if st is None:
        return 0, 0
    if not stat.S_ISDIR(st.st_mode):
        return 1, st.st_size if stat.S_ISREG(st.st_mode) else 0
    count = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(path):
        for name in filenames:
            count += 1
            child = _lstat(Path(dirpath) / name)
            if child is not None and stat.S_ISREG(child.st_mode):
                total_bytes += child.st_size
            if count >= cap:
                return cap, total_bytes
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                count += 1
                if count >= cap:
                    return cap, total_bytes
    return count, total_bytes


def _streaming_same_file(a: Path, b: Path, max_bytes: int) -> bool:
    st_a, st_b = _lstat(a), _lstat(b)
    if st_a is None or st_b is None or st_a.st_size != st_b.st_size:
        return False
    if st_a.st_size > max_bytes:
        return False
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            ca, cb = fa.read(_HASH_CHUNK), fb.read(_HASH_CHUNK)
            if ca != cb:
                return False
            if not ca:
                return True


def _same_entry(
    upper: Path, upper_st: os.stat_result, lower: Path, lower_st: os.stat_result, max_bytes: int
) -> bool:
    if stat.S_IFMT(upper_st.st_mode) != stat.S_IFMT(lower_st.st_mode):
        return False
    if stat.S_IMODE(upper_st.st_mode) != stat.S_IMODE(lower_st.st_mode):
        return False
    if stat.S_ISLNK(upper_st.st_mode):
        return os.readlink(upper) == os.readlink(lower)
    if stat.S_ISREG(upper_st.st_mode):
        return upper_st.st_size == lower_st.st_size and _streaming_same_file(upper, lower, max_bytes)
    return False


def walk_overlay_effects(
    upper_dir: Path,
    lower_dir: Path,
    found: list[Effect],
    *,
    early_stop_count: int = 256,
    max_compare_bytes: int = 64 << 20,
) -> None:
    """Extract filesystem effects from an overlayfs upper layer with bounded subtree scans."""
    for entry in os.scandir(upper_dir):
        upper = Path(entry.path)
        lower = lower_dir / entry.name
        st = entry.stat(follow_symlinks=False)
        lower_st = _lstat(lower)

        if _is_whiteout(st):
            if lower_st is not None:
                files, size = _bounded_tree_size(lower, early_stop_count)
                found.append(Effect(lower, "deleted", stat.S_ISDIR(lower_st.st_mode), files, size))
            continue

        if stat.S_ISDIR(st.st_mode):
            if lower_st is None:
                files, _ = _bounded_tree_size(upper, early_stop_count)
                found.append(Effect(lower, "created", True, files, 0))
                continue
            if not stat.S_ISDIR(lower_st.st_mode):
                files, _ = _bounded_tree_size(upper, early_stop_count)
                _, lost = _bounded_tree_size(lower, early_stop_count)
                found.append(Effect(lower, "modified", True, files, lost))
                continue
            opaque = _is_opaque(upper)
            if opaque:
                for child in os.scandir(lower):
                    if _lstat(upper / child.name) is None:
                        cpath = Path(child.path)
                        cst = _lstat(cpath)
                        files, size = _bounded_tree_size(cpath, early_stop_count)
                        found.append(
                            Effect(cpath, "deleted", bool(cst and stat.S_ISDIR(cst.st_mode)), files, size)
                        )
            elif stat.S_IMODE(st.st_mode) != stat.S_IMODE(lower_st.st_mode):
                found.append(Effect(lower, "modified", True, 0, 0, metadata_only=True))
            walk_overlay_effects(
                upper,
                lower,
                found,
                early_stop_count=early_stop_count,
                max_compare_bytes=max_compare_bytes,
            )
            continue

        if lower_st is None:
            found.append(Effect(lower, "created", False, 1, 0))
        elif stat.S_ISDIR(lower_st.st_mode):
            files, size = _bounded_tree_size(lower, early_stop_count)
            found.append(Effect(lower, "modified", False, files, size))
        elif not _same_entry(upper, st, lower, lower_st, max_compare_bytes):
            shrink = lower_st.st_size - st.st_size if stat.S_ISREG(st.st_mode) else lower_st.st_size
            found.append(Effect(lower, "modified", False, 1, max(0, shrink)))


def _collect_opaque_dirs(upper_dir: Path, lower_dir: Path, out: list[Path]) -> None:
    """Find every directory in `upper_dir` that will trigger a full-tree replacement on apply."""
    for entry in os.scandir(upper_dir):
        upper = Path(entry.path)
        lower = lower_dir / entry.name
        st = entry.stat(follow_symlinks=False)
        lower_st = _lstat(lower)
        if _is_whiteout(st):
            if lower_st is not None and stat.S_ISDIR(lower_st.st_mode):
                out.append(lower)
            continue
        if stat.S_ISDIR(st.st_mode):
            if lower_st is not None and stat.S_ISDIR(lower_st.st_mode):
                if _is_opaque(upper):
                    out.append(lower)
                else:
                    _collect_opaque_dirs(upper, lower, out)
        elif lower_st is not None and stat.S_ISDIR(lower_st.st_mode):
            out.append(lower)


def build_bwrap_argv(
    command: str,
    *,
    cwd: Path,
    bwrap_bin: str = "bwrap",
    shell: str = "/bin/bash",
    allow_network: bool = False,
    private_tmp: Path | None = None,
    overlays: Sequence[tuple[Path, Path, Path, Path | None]] = (),
    ro_views: Sequence[tuple[Path, tuple[Path, ...]]] = (),
    ro_binds: Sequence[Path] = (),
    write_binds: Sequence[Path] = (),
    secret_masks: Sequence[tuple[Path, bool]] = (),
) -> list[str]:
    """Construct bubblewrap command line with namespace isolation, overlays, and secret masks."""
    argv = [
        bwrap_bin,
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--new-session",
    ]
    if not allow_network:
        argv.append("--unshare-net")
    argv += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
    if private_tmp is not None:
        argv += ["--bind", str(private_tmp), "/tmp"]
    else:
        argv += ["--tmpfs", "/tmp"]

    for target in sorted(ro_binds, key=lambda p: len(p.parts)):
        argv += ["--ro-bind", str(target), str(target)]

    for target, upper, work, session_layer in sorted(overlays, key=lambda item: len(item[0].parts)):
        argv += ["--overlay-src", str(target)]
        if session_layer is not None:
            argv += ["--overlay-src", str(session_layer)]
        argv += ["--overlay", str(upper), str(work), str(target)]

    for target, layers in sorted(ro_views, key=lambda item: len(item[0].parts)):
        argv += ["--overlay-src", str(target)]
        for layer in layers:
            argv += ["--overlay-src", str(layer)]
        argv += ["--ro-overlay", str(target)]

    for directory in write_binds:
        argv += ["--bind", str(directory), str(directory)]

    for secret_path, is_dir in secret_masks:
        if is_dir:
            argv += ["--tmpfs", str(secret_path)]
        else:
            argv += ["--ro-bind", "/dev/null", str(secret_path)]

    argv += ["--chdir", str(cwd), "--", shell, "-c", command]
    return argv


def collect_secret_masks(home: Path | None, config: PolicyConfig) -> list[tuple[Path, bool]]:
    if not config.mask_secrets or home is None:
        return []
    masks: list[tuple[Path, bool]] = []
    for rel in config.secret_paths:
        target = home / rel
        st = _lstat(target)
        if st is None:
            continue
        masks.append((target, stat.S_ISDIR(st.st_mode)))
    return masks


@dataclass(frozen=True)
class _OverlayLayer:
    target: Path
    upper: Path
    work: Path
    session: Path | None = None


class LinuxOverlaySession(TransactionSession):
    backend_name = "linux_overlay"
    is_pre_exec_isolated = True

    def __init__(
        self,
        *,
        workspace: Path,
        scratch: Path,
        config: PolicyConfig,
        session_cache_dir: Path | None = None,
        private_tmp: Path | None = None,
        writable_grants: Sequence[Path] = (),
        bwrap_bin: str = "bwrap",
    ) -> None:
        self.workspace = workspace.resolve()
        self.config = config
        self.private_tmp = private_tmp
        self.bwrap_bin = bwrap_bin
        scratch.mkdir(parents=True, exist_ok=True)
        self._root: Path | None = Path(tempfile.mkdtemp(prefix="eg-tx-", dir=scratch))
        root_st = _lstat(self._root)
        self._created_cutoff_ns: int = max(
            root_st.st_mtime_ns if root_st is not None else 0,
            time.time_ns(),
        )
        self._held_fingerprints: dict[str, EntryFingerprint | None] = {}
        self.layers: list[_OverlayLayer] = []
        self._home = Path(os.path.expanduser("~")).resolve()

        targets: list[tuple[Path, Path | None]] = [(self.workspace, None)]
        seen_targets: set[Path] = {self.workspace}

        # Mount explicit writable grants as CoW overlays so HELD verdicts never leak to disk.
        for grant in writable_grants:
            resolved = Path(grant).resolve()
            if resolved.is_dir() and resolved not in seen_targets:
                targets.append((resolved, None))
                seen_targets.add(resolved)

        if session_cache_dir is not None:
            cache_target = Path(os.environ.get("XDG_CACHE_HOME", self._home / ".cache")).resolve()
            if (
                cache_target.exists()
                and cache_target not in seen_targets
                and not _within(cache_target, self.workspace)
                and not _within(self.workspace, cache_target)
            ):
                session_cache_dir.mkdir(parents=True, exist_ok=True)
                targets.append((cache_target, session_cache_dir.resolve()))
                seen_targets.add(cache_target)

        if (
            config.permissive_home
            and self._home not in seen_targets
            and not _within(self._home, self.workspace)
        ):
            targets.append((self._home, None))
            seen_targets.add(self._home)

        for idx, (target, sess) in enumerate(targets):
            upper = self._root / f"{idx}.upper"
            work = self._root / f"{idx}.work"
            upper.mkdir()
            work.mkdir()
            self.layers.append(_OverlayLayer(target=target, upper=upper, work=work, session=sess))

    def _secret_masks(self) -> list[tuple[Path, bool]]:
        return collect_secret_masks(self._home, self.config)

    def run(
        self,
        command: str,
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        read_only: bool = False,
    ) -> BackendRun:
        if read_only:
            overlays: tuple[tuple[Path, Path, Path, Path | None], ...] = ()
            ro_binds: tuple[Path, ...] = (self.workspace,)
        else:
            overlays = tuple((layer.target, layer.upper, layer.work, layer.session) for layer in self.layers)
            ro_binds = ()
        argv = build_bwrap_argv(
            command,
            cwd=cwd,
            bwrap_bin=self.bwrap_bin,
            allow_network=self.config.allow_network,
            private_tmp=self.private_tmp,
            overlays=overlays,
            ro_binds=ro_binds,
            secret_masks=self._secret_masks(),
        )
        run_env = dict(env if env is not None else os.environ)
        if self.private_tmp is not None:
            run_env.update(TMPDIR="/tmp", TEMP="/tmp", TMP="/tmp")
        started = time.perf_counter()
        try:
            done = subprocess.run(
                argv,
                env=run_env,
                capture_output=True,
                timeout=timeout,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            return BackendRun(
                returncode=done.returncode,
                stdout=done.stdout.decode("utf-8", errors="replace"),
                stderr=done.stderr.decode("utf-8", errors="replace"),
                timed_out=False,
                duration_ms=(time.perf_counter() - started) * 1000.0,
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
        views = tuple(
            (layer.target, (*((layer.session,) if layer.session else ()), layer.upper))
            for layer in self.layers
        )
        argv = build_bwrap_argv(
            command,
            cwd=cwd,
            bwrap_bin=self.bwrap_bin,
            allow_network=False,
            ro_views=views,
        )
        try:
            done = subprocess.run(
                argv,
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
        return self.layers[0].upper

    def extract_effects(self, *, early_stop_count: int = 256) -> tuple[Effect, ...]:
        found: list[Effect] = []
        for layer in self.layers:
            walk_overlay_effects(
                layer.upper,
                layer.target,
                found,
                early_stop_count=early_stop_count,
                max_compare_bytes=self.config.max_inspection_bytes,
            )
        return tuple(found)

    def expand_backup_dirs(self, roots: Sequence[Path]) -> tuple[str, ...]:
        """Return workspace-relative (or granted absolute) dirs whose subtree will be replaced/deleted."""
        selected = tuple(Path(r).resolve() for r in roots)
        dirs: list[Path] = []
        for layer in self.layers:
            if layer.session is not None:
                continue
            if not any(_within(layer.target, r) or _within(r, layer.target) for r in selected):
                continue
            _collect_opaque_dirs(layer.upper, layer.target, dirs)
        keys: list[str] = []
        for d in dirs:
            if not any(_within(d, r) or _within(r, d) for r in selected):
                continue
            if _within(d, self.workspace) and d != self.workspace:
                keys.append(d.relative_to(self.workspace).as_posix())
            elif d != self.workspace:
                keys.append(str(d.resolve()))
        return tuple(dict.fromkeys(keys))

    def capture_held_fingerprints(self, effects: Sequence[Effect]) -> None:
        """Record exact live lower-layer fingerprints for touched paths before holding."""
        for e in effects:
            key = str(e.path.resolve())
            self._held_fingerprints[key] = fingerprint_entry(e.path)

    def check_external_conflicts(self, effects: Sequence[Effect]) -> list[Path]:
        """Detect concurrent external edits to lower paths during run or while HELD."""
        conflicts: list[Path] = []
        for e in effects:
            resolved = e.path.resolve()
            key = str(resolved)
            if key in self._held_fingerprints:
                expected = self._held_fingerprints[key]
                actual = fingerprint_entry(resolved)
                if (expected is None) != (actual is None):
                    conflicts.append(e.path)
                elif expected is not None and actual is not None:
                    if (
                        expected.kind != actual.kind
                        or (expected.kind == "file" and expected.sha256 != actual.sha256)
                        or (expected.kind == "symlink" and expected.link_target != actual.link_target)
                    ):
                        conflicts.append(e.path)
                continue
            # Live run path (not yet held): check lower-layer mtime/ctime against session start cutoff.
            st = _lstat(resolved)
            if st is None:
                if e.kind == "modified":
                    conflicts.append(e.path)
                continue
            if max(st.st_mtime_ns, st.st_ctime_ns) > self._created_cutoff_ns:
                conflicts.append(e.path)
        return conflicts

    def serialize_state(self, held_effects: Sequence[Effect] = ()) -> dict:
        if held_effects and not self._held_fingerprints:
            self.capture_held_fingerprints(held_effects)
        return {
            "backend": self.backend_name,
            "workspace": str(self.workspace),
            "root": str(self._root) if self._root is not None else "",
            "bwrap_bin": self.bwrap_bin,
            "created_cutoff_ns": self._created_cutoff_ns,
            "layers": [
                {
                    "target": str(layer.target),
                    "upper": str(layer.upper),
                    "work": str(layer.work),
                    "session": str(layer.session) if layer.session is not None else None,
                }
                for layer in self.layers
            ],
            "held_fingerprints": {
                k: (v.to_dict() if v is not None else None)
                for k, v in self._held_fingerprints.items()
            },
        }

    @classmethod
    def from_serialized(cls, state: dict, config: PolicyConfig) -> LinuxOverlaySession:
        sess = cls.__new__(cls)
        sess.workspace = Path(state["workspace"]).resolve()
        sess.config = config
        sess.private_tmp = None
        sess.bwrap_bin = str(state.get("bwrap_bin", "bwrap"))
        root_str = state.get("root", "")
        sess._root = Path(root_str) if root_str else None
        sess._home = Path(os.path.expanduser("~")).resolve()
        sess._created_cutoff_ns = int(state.get("created_cutoff_ns", 0))
        sess.layers = [
            _OverlayLayer(
                target=Path(item["target"]),
                upper=Path(item["upper"]),
                work=Path(item["work"]),
                session=Path(item["session"]) if item.get("session") else None,
            )
            for item in state.get("layers", ())
        ]
        sess._held_fingerprints = {
            k: (EntryFingerprint.from_dict(v) if v is not None else None)
            for k, v in (state.get("held_fingerprints") or {}).items()
        }
        return sess

    def _deepest_layer(self, path: Path) -> _OverlayLayer | None:
        matches = [layer for layer in self.layers if _within(path, layer.target)]
        return max(matches, key=lambda layer: len(layer.target.parts)) if matches else None

    def staged_path(self, real_path: Path) -> Path | None:
        layer = self._deepest_layer(real_path)
        if layer is None:
            return None
        candidate = layer.upper / real_path.relative_to(layer.target)
        return candidate if _lstat(candidate) is not None else None

    def staged_files(self, real_path: Path) -> Iterator[tuple[Path, Path]]:
        layer = self._deepest_layer(real_path)
        if layer is None:
            return
        upper = layer.upper / real_path.relative_to(layer.target)
        st = _lstat(upper)
        if st is None:
            return
        if stat.S_ISREG(st.st_mode):
            yield real_path, upper
        elif stat.S_ISDIR(st.st_mode):
            for dirpath, _, filenames in os.walk(upper):
                for name in filenames:
                    staged = Path(dirpath) / name
                    if stat.S_ISREG(os.lstat(staged).st_mode):
                        yield real_path / staged.relative_to(upper), staged

    def apply(
        self,
        roots: Sequence[Path],
        *,
        keep: bool = False,
        on_step: Callable[[str], None] | None = None,
    ) -> None:
        selected = tuple(Path(r).resolve() for r in roots)
        for layer in self.layers:
            if layer.session is not None:
                _merge_into_session(layer.upper, layer.session)
                continue
            if any(_within(layer.target, r) for r in selected):
                _apply_tree(layer.upper, layer.target, None, self.config.max_inspection_bytes, on_step=on_step)
            elif any(_within(r, layer.target) for r in selected):
                _apply_tree(layer.upper, layer.target, selected, self.config.max_inspection_bytes, on_step=on_step)
        if not keep:
            self.discard()

    def discard(self) -> None:
        if self._root is not None and self._root.exists():
            _remove_tree(self._root)
        self._root = None


def _merge_into_session(upper_dir: Path, session_dir: Path) -> None:
    for entry in list(os.scandir(upper_dir)):
        upper = Path(entry.path)
        below = session_dir / entry.name
        st = entry.stat(follow_symlinks=False)
        below_st = _lstat(below)
        if (
            stat.S_ISDIR(st.st_mode)
            and not _is_opaque(upper)
            and below_st is not None
            and stat.S_ISDIR(below_st.st_mode)
            and not _is_opaque(below)
        ):
            _merge_into_session(upper, below)
            continue
        if below_st is not None:
            _remove_tree(below)
        os.rename(upper, below)


def _move_entry(src: Path, dst: Path) -> None:
    try:
        os.rename(src, dst)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        if src.is_dir() and not src.is_symlink():
            shutil.copytree(src, dst, symlinks=True)
        else:
            shutil.copy2(src, dst, follow_symlinks=False)
    _strip_overlay_xattrs(dst)


def _apply_tree(
    upper_dir: Path,
    lower_dir: Path,
    roots: tuple[Path, ...] | None,
    max_compare_bytes: int,
    *,
    on_step: Callable[[str], None] | None = None,
) -> None:
    for entry in list(os.scandir(upper_dir)):
        upper = Path(entry.path)
        lower = lower_dir / entry.name
        if roots is not None and not any(_within(lower, r) for r in roots):
            if entry.is_dir(follow_symlinks=False) and any(_within(r, lower) for r in roots):
                if _lstat(lower) is None and not _is_opaque(upper):
                    lower.mkdir(parents=True, exist_ok=True)
                lst = _lstat(lower)
                if lst is not None and stat.S_ISDIR(lst.st_mode):
                    _apply_tree(upper, lower, roots, max_compare_bytes, on_step=on_step)
            continue
        if on_step:
            on_step(f"apply:{lower}")
        st = entry.stat(follow_symlinks=False)
        if _is_whiteout(st):
            _remove_tree(lower)
            continue
        lower_st = _lstat(lower)
        if stat.S_ISDIR(st.st_mode):
            if lower_st is not None and stat.S_ISDIR(lower_st.st_mode) and not _is_opaque(upper):
                _apply_tree(upper, lower, None, max_compare_bytes, on_step=on_step)
                with contextlib.suppress(OSError):
                    os.chmod(lower, stat.S_IMODE(st.st_mode))
                    os.utime(lower, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
            else:
                _remove_tree(lower)
                _move_entry(upper, lower)
            continue
        if lower_st is not None and stat.S_ISDIR(lower_st.st_mode):
            _remove_tree(lower)
        if (
            lower_st is not None
            and not stat.S_ISDIR(lower_st.st_mode)
            and _same_entry(upper, st, lower, lower_st, max_compare_bytes)
        ):
            if st.st_mtime_ns != lower_st.st_mtime_ns and not stat.S_ISLNK(st.st_mode):
                with contextlib.suppress(OSError):
                    os.utime(lower, ns=(st.st_atime_ns, st.st_mtime_ns))
            continue
        _move_entry(upper, lower)


@functools.lru_cache(maxsize=8)
def _probe_linux_overlay(scratch_str: str) -> tuple[bool, str]:
    if not sys.platform.startswith("linux"):
        return False, f"requires Linux (current: {sys.platform})"
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False, "bubblewrap (`bwrap`) not found in PATH"
    scratch = Path(scratch_str)
    try:
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="eg-probe-", dir=scratch) as probe:
            target = Path(probe) / "ws"
            target.mkdir()
            sess = LinuxOverlaySession(
                workspace=target,
                scratch=Path(probe) / "tx",
                config=PolicyConfig(mask_secrets=False),
                bwrap_bin=bwrap,
            )
            try:
                res = sess.run("echo ok > probe.txt", cwd=target, timeout=15.0)
                if res.returncode != 0:
                    return False, f"bwrap overlay probe failed (rc={res.returncode}): {res.stderr.strip()}"
                effects = sess.extract_effects()
                if [e.path.name for e in effects] != ["probe.txt"]:
                    return False, f"unexpected probe effects: {effects}"
                return True, f"bubblewrap ({bwrap}) + unprivileged overlayfs ready"
            finally:
                sess.discard()
    except OSError as exc:
        return False, f"overlay probe error: {exc}"


class LinuxOverlayBackend(TransactionBackend):
    name = "linux_overlay"
    is_pre_exec_isolated = True

    def is_available(self, scratch: Path) -> tuple[bool, str]:
        return _probe_linux_overlay(str(scratch.resolve()))

    def create_session(
        self,
        *,
        workspace: Path,
        scratch: Path,
        config: PolicyConfig,
        session_cache_dir: Path | None = None,
        private_tmp: Path | None = None,
        writable_grants: Sequence[Path] = (),
    ) -> LinuxOverlaySession:
        bwrap = shutil.which("bwrap") or "bwrap"
        return LinuxOverlaySession(
            workspace=workspace,
            scratch=scratch,
            config=config,
            session_cache_dir=session_cache_dir,
            private_tmp=private_tmp,
            writable_grants=writable_grants,
            bwrap_bin=bwrap,
        )
