"""Content-Addressed Undo Store (CAS) and crash-safe Write-Ahead Log (WAL).

Every commit writes immutable pre-images of ONLY the paths touched by the
transaction (O(touched_files)) into a SHA-256 content-addressed store and
persists an atomic WAL entry (`PREPARING -> APPLYING -> COMMITTED / ROLLED_BACK`)
before mutating the workspace.

This unlocks three properties absent from raw overlayfs commits:
1. Crash consistency: an interrupted commit recovers cleanly to its exact
   pre-commit state via `recover_incomplete()`.
2. Instant time-travel undo: even committed commands can be reverted via
   `rollback(tx_id)` in O(touched_files).
3. Origin-version pinning: the first-seen pre-session content of every touched
   original file is pinned lazily in `origins.json`, allowing cumulative content
   erosion checks across arbitrary multi-step sessions without copying the repo.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from .models import PreImage, TxState

CHUNK_SIZE = 65_536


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
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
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
                    try:
                        os.chmod(child, 0o700)
                    except OSError:
                        pass
        shutil.rmtree(path)
    else:
        path.unlink()


class CASStore:
    """Immutable SHA-256 content-addressed blob storage."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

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
            tmp_path.unlink(missing_ok=True)
            raise
        return digest

    def store_file(self, src: Path) -> tuple[str, int]:
        """Stream-hash and store a regular file; returns (sha256, size)."""
        hasher = hashlib.sha256()
        size = 0
        with open(src, "rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):
                hasher.update(chunk)
                size += len(chunk)
        digest = hasher.hexdigest()
        dest = self.blob_path(digest)
        if dest.exists():
            return digest, size
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".blob-", dir=dest.parent)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out_fh, open(src, "rb") as in_fh:
                shutil.copyfileobj(in_fh, out_fh, CHUNK_SIZE)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            os.replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return digest, size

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
                try:
                    os.chmod(tmp_path, stat.S_IMODE(mode))
                except OSError:
                    pass
            if mtime_ns is not None:
                try:
                    os.utime(tmp_path, ns=(mtime_ns, mtime_ns))
                except OSError:
                    pass
            os.replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise


class WALManager:
    """Manages ACID transaction journals, lazy origin pinning, and rollbacks."""

    def __init__(self, state_dir: Path, workspace: Path) -> None:
        self.state_dir = Path(state_dir)
        self.workspace = Path(workspace).resolve()
        self.cas = CASStore(self.state_dir / "cas")
        self.wal_dir = self.state_dir / "wal"
        self.wal_dir.mkdir(parents=True, exist_ok=True)
        self.origins_path = self.state_dir / "origins.json"
        self.audit_path = self.state_dir / "audit.jsonl"
        self._origins: dict[str, dict] = self._load_origins()

    def _load_origins(self) -> dict[str, dict]:
        if not self.origins_path.exists():
            return {}
        try:
            return json.loads(self.origins_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_origins(self) -> None:
        _atomic_write_json(self.origins_path, self._origins)

    def pin_origin(self, rel_path: str, pre_image: PreImage) -> None:
        """Pin the session-original state of a file on first touch (idempotent)."""
        if rel_path in self._origins:
            return
        self._origins[rel_path] = pre_image.to_dict()
        self._save_origins()

    def origin_bytes(self, rel_path: str, max_bytes: int | None = None) -> bytes | None:
        """Return session-original bytes of `rel_path` if previously pinned."""
        entry = self._origins.get(rel_path)
        if not entry or entry.get("kind") != "file" or not entry.get("sha256"):
            return None
        return self.cas.read_bytes(entry["sha256"], max_bytes=max_bytes)

    def has_origin(self, rel_path: str) -> bool:
        return rel_path in self._origins

    def capture_pre_images(self, rel_paths: Iterable[str]) -> list[PreImage]:
        """Capture exact pre-images for every touched relative path (expanding directories)."""
        seen: set[str] = set()
        images: list[PreImage] = []

        def _capture_one(rel: str) -> None:
            norm = rel.strip("/")
            if not norm or norm in seen:
                return
            seen.add(norm)
            full = self.workspace / norm
            try:
                st = os.lstat(full)
            except FileNotFoundError:
                images.append(PreImage(rel_path=norm, kind="missing"))
                return
            if stat.S_ISLNK(st.st_mode):
                images.append(
                    PreImage(
                        rel_path=norm,
                        kind="symlink",
                        mode=stat.S_IMODE(st.st_mode),
                        link_target=os.readlink(full),
                    )
                )
            elif stat.S_ISREG(st.st_mode):
                sha, size = self.cas.store_file(full)
                images.append(
                    PreImage(
                        rel_path=norm,
                        kind="file",
                        sha256=sha,
                        mode=stat.S_IMODE(st.st_mode),
                        mtime_ns=st.st_mtime_ns,
                        size=size,
                    )
                )
            elif stat.S_ISDIR(st.st_mode):
                images.append(
                    PreImage(
                        rel_path=norm,
                        kind="dir",
                        mode=stat.S_IMODE(st.st_mode),
                        mtime_ns=st.st_mtime_ns,
                    )
                )
                for dirpath, dirnames, filenames in os.walk(full):
                    for child_name in (*dirnames, *filenames):
                        child_abs = Path(dirpath) / child_name
                        child_rel = child_abs.relative_to(self.workspace).as_posix()
                        if child_rel not in seen:
                            _capture_one(child_rel)

        for rel in rel_paths:
            _capture_one(rel)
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
        verdict_summary: dict | None = None,
        pin_origins: bool = True,
    ) -> dict:
        """Persist pre-images and transition WAL to APPLYING before workspace mutation."""
        pre_images = self.capture_pre_images(rel_paths)
        if pin_origins:
            changed = False
            for img in pre_images:
                if img.rel_path not in self._origins:
                    self._origins[img.rel_path] = img.to_dict()
                    changed = True
            if changed:
                self._save_origins()
        record = {
            "tx_id": tx_id,
            "command": command,
            "backend": backend,
            "state": "APPLYING",
            "timestamp": time.time(),
            "verdict": verdict_summary or {},
            "pre_images": [img.to_dict() for img in pre_images],
        }
        _atomic_write_json(self.wal_path(tx_id), record)
        return record

    def mark_state(self, tx_id: str, state: TxState, **extra: object) -> dict:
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

    def rollback(
        self,
        tx_id: str,
        *,
        on_step: Callable[[str], None] | None = None,
    ) -> dict:
        """Atomically restore all paths touched by `tx_id` to their pre-images."""
        record = self.load_wal(tx_id)
        if record is None:
            raise KeyError(f"Unknown transaction id: {tx_id}")
        if record.get("state") == "ROLLED_BACK":
            return record

        images = [PreImage.from_dict(item) for item in record.get("pre_images", [])]
        # 1. Remove newly created paths deepest-first.
        created = sorted(
            (img for img in images if img.kind == "missing"),
            key=lambda img: len(Path(img.rel_path).parts),
            reverse=True,
        )
        for img in created:
            target = self.workspace / img.rel_path
            if on_step:
                on_step(f"remove:{img.rel_path}")
            _remove_path(target)

        # 2. Recreate directories shallowest-first.
        dirs = sorted(
            (img for img in images if img.kind == "dir"),
            key=lambda img: len(Path(img.rel_path).parts),
        )
        for img in dirs:
            target = self.workspace / img.rel_path
            if on_step:
                on_step(f"mkdir:{img.rel_path}")
            try:
                st = os.lstat(target)
                if not stat.S_ISDIR(st.st_mode):
                    _remove_path(target)
            except FileNotFoundError:
                pass
            target.mkdir(parents=True, exist_ok=True)
            if img.mode is not None:
                try:
                    os.chmod(target, stat.S_IMODE(img.mode))
                except OSError:
                    pass

        # 3. Restore files and symlinks.
        for img in images:
            if img.kind == "file" and img.sha256:
                target = self.workspace / img.rel_path
                if on_step:
                    on_step(f"restore:{img.rel_path}")
                self.cas.restore_file(img.sha256, target, img.mode, img.mtime_ns)
            elif img.kind == "symlink" and img.link_target is not None:
                target = self.workspace / img.rel_path
                if on_step:
                    on_step(f"symlink:{img.rel_path}")
                _remove_path(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(img.link_target, target)

        return self.mark_state(tx_id, "ROLLED_BACK", rolled_back_at=time.time())

    def recover_incomplete(self) -> list[str]:
        """Recover any transactions left in APPLYING state after a crash."""
        recovered: list[str] = []
        for record in self.list_wals(limit=10_000):
            if record.get("state") == "APPLYING":
                tx_id = record["tx_id"]
                self.rollback(tx_id)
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
