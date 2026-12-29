"""Content-Addressed Undo Store (CAS) and crash-recoverable Write-Ahead Log (WAL).

Hardened against real concurrency and crash edge cases:
1. Single-pass streaming CAS writes (no hash-then-reopen TOCTOU race).
2. Per-transaction cross-process advisory file locks (`flock` / `msvcrt.locking`)
   plus an in-process active-tx registry so a second reader or process never
   misidentifies a live `APPLYING` / `ROLLING_BACK` transaction as crashed.
3. Post-commit workspace fingerprints (`post_images`) checked before rollback:
   if a user edited a file after commit, rollback refuses by default (`CONFLICT`)
   instead of destroying newer user work (optional `force=True` backs up current
   versions to CAS first).
4. Re-entrant crash-recoverable rollback (`ROLLING_BACK` persisted before any
   undo mutation; startup recovery completes interrupted rollbacks too).
5. Multi-phase WAL merging: approving the held portion of a `PARTIAL` transaction
   appends new pre-images without overwriting Phase 1's earlier pre-images.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from .models import PreImage, TxState

CHUNK_SIZE = 65_536

# Tracks (resolved_state_dir, tx_id) currently owned by this process so a
# re-entrant EffectGate opened on the same thread never rolls back a live tx.
_IN_PROCESS_LOCK = threading.Lock()
_IN_PROCESS_ACTIVE_TXS: set[tuple[Path, str]] = set()
_WORKSPACE_COMMIT_LOCKS: dict[Path, threading.RLock] = {}


def _get_workspace_rlock(state_dir: Path) -> threading.RLock:
    with _IN_PROCESS_LOCK:
        lock = _WORKSPACE_COMMIT_LOCKS.get(state_dir)
        if lock is None:
            lock = threading.RLock()
            _WORKSPACE_COMMIT_LOCKS[state_dir] = lock
        return lock


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _try_lock_fd(fd: int) -> bool:
    """Try to acquire a non-blocking exclusive OS advisory lock on `fd`."""
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock_fd(fd: int) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _remove_path(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        for dirpath, dirnames, _ in os.walk(path):
            for name in dirnames:
                child = os.path.join(dirpath, name)
                if not os.path.islink(child):
                    with contextlib.suppress(OSError):
                        os.chmod(child, 0o700)
        shutil.rmtree(path)
    else:
        path.unlink()


def _file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


class CASStore:
    """Immutable SHA-256 content-addressed blob storage with single-pass streaming writes."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._incoming = self.root / ".incoming"
        self._incoming.mkdir(parents=True, exist_ok=True)

    def blob_path(self, sha256: str) -> Path:
        return self.root / sha256[:2] / sha256

    def store_bytes(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        dest = self.blob_path(digest)
        if dest.exists():
            return digest
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".blob-", dir=dest.parent)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            raise
        return digest

    def store_file(self, src: Path) -> tuple[str, int]:
        """Single-pass stream copy into temp file while hashing (eliminates TOCTOU)."""
        fd, tmp_name = tempfile.mkstemp(prefix=".in-", dir=self._incoming)
        tmp_path = Path(tmp_name)
        hasher = hashlib.sha256()
        size = 0
        try:
            with os.fdopen(fd, "wb") as out_fh, open(src, "rb") as in_fh:
                while chunk := in_fh.read(CHUNK_SIZE):
                    hasher.update(chunk)
                    out_fh.write(chunk)
                    size += len(chunk)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            digest = hasher.hexdigest()
            dest = self.blob_path(digest)
            if dest.exists():
                tmp_path.unlink(missing_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                os.replace(tmp_path, dest)
            return digest, size
        except BaseException:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            raise

    def read_bytes(self, sha256: str, max_bytes: int | None = None) -> bytes | None:
        blob = self.blob_path(sha256)
        if not blob.exists():
            return None
        if max_bytes is not None and blob.stat().st_size > max_bytes:
            return None
        return blob.read_bytes()

    def restore_file(self, sha256: str, dest: Path, mode: int | None, mtime_ns: int | None) -> None:
        blob = self.blob_path(sha256)
        if not blob.exists():
            raise FileNotFoundError(f"CAS blob missing: {sha256}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            st = os.lstat(dest)
            if stat.S_ISDIR(st.st_mode):
                _remove_path(dest)
        except FileNotFoundError:
            pass
        fd, tmp_name = tempfile.mkstemp(prefix=".restore-", dir=dest.parent)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out_fh, open(blob, "rb") as in_fh:
                shutil.copyfileobj(in_fh, out_fh, CHUNK_SIZE)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            if mode is not None:
                with contextlib.suppress(OSError):
                    os.chmod(tmp_path, stat.S_IMODE(mode))
            if mtime_ns is not None:
                with contextlib.suppress(OSError):
                    os.utime(tmp_path, ns=(mtime_ns, mtime_ns))
            os.replace(tmp_path, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            raise


class WALManager:
    """Manages crash-recoverable transaction journals, origin pinning, and safe rollbacks."""

    def __init__(self, state_dir: Path, workspace: Path) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.workspace = Path(workspace).resolve()
        self.cas = CASStore(self.state_dir / "cas")
        self.wal_dir = self.state_dir / "wal"
        self.wal_dir.mkdir(parents=True, exist_ok=True)
        self.held_dir = self.state_dir / "held"
        self.held_dir.mkdir(parents=True, exist_ok=True)
        self.locks_dir = self.state_dir / "locks"
        self.locks_dir.mkdir(parents=True, exist_ok=True)
        self.origins_path = self.state_dir / "origins.json"
        self.audit_path = self.state_dir / "audit.jsonl"
        self.commit_log_path = self.state_dir / "commit_log.jsonl"
        self._origins: dict[str, dict] = self._load_origins()

    def _resolve_wal_path(self, key: str) -> Path:
        p = Path(key)
        return p if p.is_absolute() else self.workspace / key

    @staticmethod
    def _normalize_wal_key(key: str) -> str:
        p = Path(key)
        if p.is_absolute():
            # A link in a granted directory is an entry, not its referent.
            return str(p)
        return key.strip("/")

    @contextlib.contextmanager
    def workspace_commit_lock(self, *, timeout: float = 30.0) -> Iterator[None]:
        """Serialize workspace commits/approvals/rollbacks across threads AND processes."""
        rlock = _get_workspace_rlock(self.state_dir)
        with rlock:
            lock_path = self.locks_dir / "workspace_commit.lock"
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            acquired = False
            try:
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"1")
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if _try_lock_fd(fd):
                        acquired = True
                        break
                    time.sleep(0.01)
                if not acquired:
                    raise TimeoutError("Timed out waiting for workspace commit lock")
                yield
            finally:
                if acquired:
                    _unlock_fd(fd)
                os.close(fd)

    def _read_commit_log(self, limit: int = 512) -> list[dict]:
        if not self.commit_log_path.exists():
            return []
        try:
            lines = self.commit_log_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        entries: list[dict] = []
        for line in lines[-limit:]:
            if not line.strip():
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries

    def current_commit_seq(self) -> int:
        entries = self._read_commit_log(limit=16)
        return int(entries[-1].get("seq", 0)) if entries else 0

    def record_workspace_commit(self, tx_id: str, paths: Iterable[Path]) -> int:
        """Append a committed path set to `commit_log.jsonl` (caller holds workspace_commit_lock)."""
        seq = self.current_commit_seq() + 1
        entry = {
            "seq": seq,
            "tx_id": tx_id,
            "timestamp": time.time(),
            "paths": [str(Path(p).resolve()) for p in paths],
        }
        self.commit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.commit_log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            fh.flush()
        return seq

    def overlapping_committed_paths(self, target_paths: Iterable[Path], started_after_seq: int) -> list[Path]:
        """Return any path in `target_paths` overlapping a cross-process commit after `started_after_seq`."""
        changed: list[Path] = []
        for entry in self._read_commit_log(limit=512):
            if int(entry.get("seq", 0)) > started_after_seq:
                changed.extend(Path(p) for p in entry.get("paths", ()))
        if not changed:
            return []
        hits: list[Path] = []
        for raw in target_paths:
            p = Path(raw).resolve()
            if any(_within(p, other) or _within(other, p) for other in changed):
                hits.append(p)
        return hits

    def held_path(self, tx_id: str) -> Path:
        return self.held_dir / f"{tx_id}.json"

    def save_held(self, tx_id: str, record: dict) -> None:
        _atomic_write_json(self.held_path(tx_id), record)

    def load_held(self, tx_id: str) -> dict | None:
        path = self.held_path(tx_id)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def delete_held(self, tx_id: str) -> None:
        with contextlib.suppress(OSError):
            self.held_path(tx_id).unlink(missing_ok=True)

    def list_held_records(self) -> list[dict]:
        records: list[dict] = []
        if not self.held_dir.exists():
            return records
        for path in self.held_dir.glob("*.json"):
            try:
                records.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        records.sort(key=lambda r: float(r.get("created_at", 0.0)), reverse=True)
        return records

    def _load_origins(self) -> dict[str, dict]:
        if not self.origins_path.exists():
            return {}
        try:
            return json.loads(self.origins_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_origins(self) -> None:
        _atomic_write_json(self.origins_path, self._origins)

    def clear_origin(self, rel_path: str) -> None:
        """Drop a pinned origin (e.g. after the file is committed to Git)."""
        if rel_path in self._origins:
            self._origins.pop(rel_path, None)
            self._save_origins()

    def repin_origin(self, rel_path: str, pre_image: dict) -> None:
        """Re-anchor a file's session origin when an external user edit broke agent ownership."""
        self._origins[rel_path] = dict(pre_image)
        self._save_origins()

    def clear_all_origins(self) -> None:
        if self._origins:
            self._origins.clear()
            self._save_origins()

    def origin_bytes(self, rel_path: str, max_bytes: int | None = None) -> bytes | None:
        entry = self._origins.get(rel_path)
        if not entry or entry.get("kind") != "file" or not entry.get("sha256"):
            return None
        return self.cas.read_bytes(entry["sha256"], max_bytes=max_bytes)

    def has_origin(self, rel_path: str) -> bool:
        return rel_path in self._origins

    @contextlib.contextmanager
    def tx_lock(self, tx_id: str, *, non_blocking: bool = False) -> Iterator[bool]:
        """Acquire both in-process and cross-process exclusive ownership for `tx_id`."""
        key = (self.state_dir, tx_id)
        with _IN_PROCESS_LOCK:
            if key in _IN_PROCESS_ACTIVE_TXS:
                if non_blocking:
                    yield False
                    return
                raise RuntimeError(f"Transaction {tx_id} is already active in this process")
            _IN_PROCESS_ACTIVE_TXS.add(key)

        lock_path = self.locks_dir / f"{tx_id}.lock"
        fd: int | None = None
        acquired = False
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"1")
            if non_blocking:
                acquired = _try_lock_fd(fd)
            else:
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    if _try_lock_fd(fd):
                        acquired = True
                        break
                    time.sleep(0.01)
                if not acquired:
                    raise TimeoutError(f"Timed out waiting for lock on {tx_id}")
            yield acquired
        finally:
            if fd is not None:
                if acquired:
                    _unlock_fd(fd)
                os.close(fd)
            with _IN_PROCESS_LOCK:
                _IN_PROCESS_ACTIVE_TXS.discard(key)

    def _snapshot_single(self, rel: str, *, store_blob: bool) -> PreImage:
        full = self._resolve_wal_path(rel)
        try:
            st = os.lstat(full)
        except FileNotFoundError:
            return PreImage(rel_path=rel, kind="missing")
        if stat.S_ISLNK(st.st_mode):
            return PreImage(
                rel_path=rel,
                kind="symlink",
                mode=stat.S_IMODE(st.st_mode),
                link_target=os.readlink(full),
            )
        if stat.S_ISREG(st.st_mode):
            if store_blob:
                sha, size = self.cas.store_file(full)
            else:
                sha, size = _file_sha256(full), st.st_size
            return PreImage(
                rel_path=rel,
                kind="file",
                sha256=sha,
                mode=stat.S_IMODE(st.st_mode),
                mtime_ns=st.st_mtime_ns,
                size=size,
            )
        if stat.S_ISDIR(st.st_mode):
            return PreImage(
                rel_path=rel,
                kind="dir",
                mode=stat.S_IMODE(st.st_mode),
                mtime_ns=st.st_mtime_ns,
            )
        return PreImage(rel_path=rel, kind="missing")

    def tree_digest(self, key: str) -> str:
        """Fingerprint all entries a recursive removal would affect, including empty dirs."""
        digest = hashlib.sha256()

        def visit(path: Path, rel: str) -> None:
            st = path.lstat()
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                value = os.readlink(path)
            elif stat.S_ISREG(mode):
                value = _file_sha256(path)
            elif stat.S_ISDIR(mode):
                value = ""
            else:
                raise OSError(f"Cannot fingerprint special file: {path}")
            digest.update(json.dumps([rel, mode, value]).encode("ascii"))
            if stat.S_ISDIR(mode):
                for child in sorted(path.iterdir(), key=lambda p: p.name):
                    visit(child, f"{rel}/{child.name}")

        visit(self._resolve_wal_path(key), "")
        return digest.hexdigest()

    def capture_pre_images(
        self,
        rel_paths: Iterable[str],
        *,
        expand_dirs: Iterable[str] = (),
        store_blobs: bool = True,
    ) -> list[PreImage]:
        """Capture exact images for touched paths (workspace-relative or granted absolute).

        Directories in `expand_dirs` (e.g. deleted or opaque-replaced directories)
        are recursively expanded so every file inside them is backed up in CAS.
        Directories NOT in `expand_dirs` (e.g. metadata-only `chmod` on an
        existing directory) capture only the directory entry itself.
        """
        expand_set = {self._normalize_wal_key(p) for p in expand_dirs if self._normalize_wal_key(p)}
        seen: set[str] = set()
        images: list[PreImage] = []

        def _capture_one(raw_key: str, recurse: bool) -> None:
            norm = self._normalize_wal_key(raw_key)
            if not norm or norm in seen:
                return
            seen.add(norm)
            img = self._snapshot_single(norm, store_blob=store_blobs)
            images.append(img)
            if img.kind == "dir" and recurse:
                full = self._resolve_wal_path(norm)
                is_abs = Path(norm).is_absolute()
                for child in full.iterdir():
                    child_key = str(child) if is_abs else child.relative_to(self.workspace).as_posix()
                    _capture_one(child_key, recurse=True)

        # An explicit child entry must not hide its descendants from a
        # subsequent recursive backup of the parent.
        for rel in expand_set:
            _capture_one(rel, recurse=True)
        for rel in rel_paths:
            _capture_one(rel, recurse=False)
        return images

    def wal_path(self, tx_id: str) -> Path:
        return self.wal_dir / f"{tx_id}.json"

    def begin_apply(
        self,
        tx_id: str,
        command: str,
        rel_paths: Iterable[str],
        *,
        backend: str,
        expand_dirs: Iterable[str] = (),
        verdict_summary: dict | None = None,
        pin_origins: bool = True,
    ) -> dict:
        """Persist pre-images and transition WAL to APPLYING before workspace mutation.

        If a WAL already exists for `tx_id` (e.g. approving the held half of a
        `PARTIAL` transaction), earlier pre-images are preserved and newly
        touched paths are merged rather than overwriting Phase 1.
        """
        new_images = self.capture_pre_images(rel_paths, expand_dirs=expand_dirs, store_blobs=True)
        if pin_origins:
            changed = False
            for img in new_images:
                if img.rel_path not in self._origins:
                    self._origins[img.rel_path] = img.to_dict()
                    changed = True
            if changed:
                self._save_origins()

        existing = self.load_wal(tx_id)
        if existing is not None:
            if existing["state"] != "COMMITTED":
                raise RuntimeError(f"Cannot append to transaction in state {existing['state']}")
            # Keep the previous commit intact until the next phase succeeds.
            # Recovery of APPLYING must compensate only the interrupted phase.
            record = {
                **existing,
                "state": "APPLYING",
                "updated_at": time.time(),
                "pending_phase": {
                    "verdict": verdict_summary or {},
                    "pre_images": [img.to_dict() for img in new_images],
                },
            }
        else:
            record = {
                "tx_id": tx_id,
                "command": command,
                "backend": backend,
                "state": "APPLYING",
                "timestamp": time.time(),
                "verdict": verdict_summary or {},
                "pre_images": [img.to_dict() for img in new_images],
                "post_images": [],
            }
        _atomic_write_json(self.wal_path(tx_id), record)
        return record

    def mark_committed(self, tx_id: str, *, intended: dict[str, str] | None = None, **extra: object) -> dict:
        """Record post-commit fingerprints for all WAL paths and mark COMMITTED."""
        record = self.load_wal(tx_id)
        if record is None:
            record = {"tx_id": tx_id, "timestamp": time.time(), "pre_images": []}
        pending = record.pop("pending_phase", None)
        phase = pending or record
        before = {img["rel_path"]: img for img in record["pre_images"]}
        after = {img["rel_path"]: img for img in record.get("post_images", [])}
        for img in phase["pre_images"]:
            rel = img["rel_path"]
            before.setdefault(rel, img)
            post = self._snapshot_single(rel, store_blob=False).to_dict()
            if post["kind"] == "dir" and before[rel]["kind"] != "dir":
                post["tree_digest"] = self.tree_digest(rel)
            # An external save after apply must not become our rollback target.
            if intended and rel in intended and post.get("sha256") != intended[rel]:
                post["external_change"] = True
            after[rel] = post
        if pending:
            record.setdefault("phases", [record["verdict"]]).append(pending["verdict"])
            record["verdict"] = pending["verdict"]
        record["pre_images"] = list(before.values())
        record["post_images"] = list(after.values())
        record["state"] = "COMMITTED"
        record["updated_at"] = time.time()
        record.update(extra)
        _atomic_write_json(self.wal_path(tx_id), record)
        return record

    def mark_state(self, tx_id: str, state: TxState, **extra: object) -> dict:
        if state == "COMMITTED":
            return self.mark_committed(tx_id, **extra)
        path = self.wal_path(tx_id)
        if path.exists():
            record = json.loads(path.read_text(encoding="utf-8"))
        else:
            record = {"tx_id": tx_id, "timestamp": time.time(), "pre_images": []}
        record["state"] = state
        record["updated_at"] = time.time()
        record.update(extra)
        _atomic_write_json(path, record)
        return record

    def load_wal(self, tx_id: str) -> dict | None:
        path = self.wal_path(tx_id)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def list_wals(self, limit: int = 50) -> list[dict]:
        records: list[dict] = []
        for path in self.wal_dir.glob("*.json"):
            try:
                records.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        records.sort(key=lambda r: r.get("timestamp", 0.0), reverse=True)
        return records[:limit]

    def post_commit_conflicts(self, record: dict) -> list[str]:
        """Compare live workspace against `post_images`; return paths modified after commit."""
        conflicts: list[str] = []
        original = {img["rel_path"]: img["kind"] for img in record["pre_images"]}
        for item in record.get("post_images", []):
            if item.get("external_change"):
                conflicts.append(item["rel_path"])
                continue
            expected = PreImage.from_dict(item)
            try:
                actual = self._snapshot_single(expected.rel_path, store_blob=False)
                if actual.kind == expected.kind == "dir" and original.get(expected.rel_path) != "dir":
                    # Old journals without a subtree digest cannot establish safe removal.
                    if item.get("tree_digest") != self.tree_digest(expected.rel_path):
                        conflicts.append(expected.rel_path)
                        continue
            except OSError:
                conflicts.append(expected.rel_path)
                continue
            if actual.kind != expected.kind:
                conflicts.append(expected.rel_path)
            elif actual.mode != expected.mode:
                conflicts.append(expected.rel_path)
            elif expected.kind == "file" and actual.sha256 != expected.sha256:
                conflicts.append(expected.rel_path)
            elif expected.kind == "symlink" and actual.link_target != expected.link_target:
                conflicts.append(expected.rel_path)
        return conflicts

    def _verify_restored(self, images: list[PreImage]) -> list[str]:
        mismatches: list[str] = []
        for img in images:
            actual = self._snapshot_single(img.rel_path, store_blob=False)
            if actual.kind != img.kind:
                mismatches.append(f"{img.rel_path}: expected {img.kind}, got {actual.kind}")
            elif img.kind == "file" and actual.sha256 != img.sha256:
                mismatches.append(f"{img.rel_path}: content hash mismatch")
            elif img.kind == "symlink" and actual.link_target != img.link_target:
                mismatches.append(f"{img.rel_path}: symlink target mismatch")
            elif img.kind == "dir" and img.mode is not None and sys.platform != "win32" and actual.mode != img.mode:
                mismatches.append(f"{img.rel_path}: dir mode mismatch")
        return mismatches

    def rollback(
        self,
        tx_id: str,
        *,
        force: bool = False,
        hold_lock: bool = True,
        on_step: Callable[[str], None] | None = None,
    ) -> dict:
        """Restore paths touched by `tx_id` to their pre-images with conflict & crash safety.

        - For `COMMITTED` transactions, verifies all `post_images` first. If any
          path was edited after commit and `force=False`, returns `state="CONFLICT"`
          without mutating the workspace.
        - Persists `ROLLING_BACK` before mutating disk so an interrupted rollback
          is completed automatically by `recover_incomplete()`.
        """
        ctx = self.tx_lock(tx_id) if hold_lock else contextlib.nullcontext(True)
        with ctx:
            record = self.load_wal(tx_id)
            if record is None:
                raise KeyError(f"Unknown transaction id: {tx_id}")
            cur_state = record.get("state")
            if cur_state == "ROLLED_BACK":
                return record

            # Version conflict check for clean committed transactions.
            if cur_state == "COMMITTED" and not force:
                conflicts = self.post_commit_conflicts(record)
                if conflicts:
                    return {
                        **record,
                        "state": "CONFLICT",
                        "rolled_back": False,
                        "conflicts": conflicts,
                        "message": (
                            "Rollback refused: workspace paths were modified after commit: "
                            + ", ".join(conflicts[:5])
                        ),
                    }

            if cur_state == "COMMITTED" and force:
                # Safety backup of conflicting current files in CAS before overwriting.
                conflicts = self.post_commit_conflicts(record)
                if conflicts:
                    backup_imgs = self.capture_pre_images(conflicts, expand_dirs=conflicts, store_blobs=True)
                    record["force_backup_images"] = [img.to_dict() for img in backup_imgs]

            # Persist ROLLING_BACK before mutating disk so interruptions are recoverable.
            record["state"] = "ROLLING_BACK"
            record["updated_at"] = time.time()
            _atomic_write_json(self.wal_path(tx_id), record)

            phase = record.get("pending_phase", record)
            images = [PreImage.from_dict(item) for item in phase["pre_images"]]

            # 1. Remove newly created paths deepest-first.
            created = sorted(
                (img for img in images if img.kind == "missing"),
                key=lambda img: len(self._resolve_wal_path(img.rel_path).parts),
                reverse=True,
            )
            for img in created:
                target = self._resolve_wal_path(img.rel_path)
                if on_step:
                    on_step(f"remove:{img.rel_path}")
                _remove_path(target)

            # 2. Recreate directories shallowest-first (restore permissions after files).
            dirs = sorted(
                (img for img in images if img.kind == "dir"),
                key=lambda img: len(self._resolve_wal_path(img.rel_path).parts),
            )
            for img in dirs:
                target = self._resolve_wal_path(img.rel_path)
                if on_step:
                    on_step(f"mkdir:{img.rel_path}")
                try:
                    st = os.lstat(target)
                    if not stat.S_ISDIR(st.st_mode):
                        _remove_path(target)
                except FileNotFoundError:
                    pass
                target.mkdir(parents=True, exist_ok=True)
                with contextlib.suppress(OSError):
                    os.chmod(target, 0o700)

            # 3. Restore files and symlinks.
            for img in images:
                if img.kind == "file" and img.sha256:
                    target = self._resolve_wal_path(img.rel_path)
                    if on_step:
                        on_step(f"restore:{img.rel_path}")
                    self.cas.restore_file(img.sha256, target, img.mode, img.mtime_ns)
                elif img.kind == "symlink" and img.link_target is not None:
                    target = self._resolve_wal_path(img.rel_path)
                    if on_step:
                        on_step(f"symlink:{img.rel_path}")
                    _remove_path(target)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(img.link_target, target)

            # 4. Restore directory modes deepest-first (in case mode removes write bit).
            for img in reversed(dirs):
                if img.mode is not None:
                    target = self._resolve_wal_path(img.rel_path)
                    with contextlib.suppress(OSError):
                        os.chmod(target, stat.S_IMODE(img.mode))

            mismatches = self._verify_restored(images)
            if mismatches:
                raise RuntimeError("Rollback verification failed: " + "; ".join(mismatches[:5]))

            if "pending_phase" in record:
                del record["pending_phase"]
                record.update(state="COMMITTED", updated_at=time.time())
                _atomic_write_json(self.wal_path(tx_id), record)
                return record
            return self.mark_state(tx_id, "ROLLED_BACK", rolled_back=True, rolled_back_at=time.time())

    def recover_incomplete(self) -> list[str]:
        """Recover crashed APPLYING or ROLLING_BACK transactions without touching live ones."""
        recovered: list[str] = []
        for record in self.list_wals(limit=10_000):
            if record.get("state") not in {"APPLYING", "ROLLING_BACK"}:
                continue
            tx_id = record["tx_id"]
            with self.tx_lock(tx_id, non_blocking=True) as acquired:
                if not acquired:
                    # Another live process or in-process call actively owns this tx.
                    continue
                fresh = self.load_wal(tx_id)
                if fresh is None or fresh.get("state") not in {"APPLYING", "ROLLING_BACK"}:
                    continue
                self.rollback(tx_id, force=True, hold_lock=False)
                recovered.append(tx_id)
        return recovered

    def append_audit(self, entry: dict) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            fh.flush()

    def read_audit(self, limit: int = 50) -> list[dict]:
        if not self.audit_path.exists():
            return []
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        items = []
        for line in reversed(lines):
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
            if len(items) >= limit:
                break
        return items
