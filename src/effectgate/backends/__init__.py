"""Backend registry, automatic selection, and host capability diagnostics."""
from __future__ import annotations

from pathlib import Path

from ..models import PolicyConfig
from .base import BackendRun, TransactionBackend, TransactionSession
from .linux_overlay import LinuxOverlayBackend, LinuxOverlaySession
from .macos_apfs import MacOSAPFSBackend, MacOSAPFSSession
from .snapshot import ShadowSnapshotBackend, ShadowSnapshotSession

__all__ = [
    "BackendRun",
    "LinuxOverlayBackend",
    "MacOSAPFSBackend",
    "ShadowSnapshotBackend",
    "TransactionBackend",
    "TransactionSession",
    "diagnose_backends",
    "rehydrate_session",
    "select_backend",
]


def rehydrate_session(state: dict, config: PolicyConfig) -> TransactionSession:
    """Reconstruct a persisted staged TransactionSession in another process."""
    backend = str(state.get("backend", ""))
    mapping: dict[str, type[TransactionSession]] = {
        LinuxOverlaySession.backend_name: LinuxOverlaySession,
        MacOSAPFSSession.backend_name: MacOSAPFSSession,
        ShadowSnapshotSession.backend_name: ShadowSnapshotSession,
    }
    cls = mapping.get(backend)
    if cls is None:
        raise ValueError(f"Cannot rehydrate unknown backend session: {backend!r}")
    return cls.from_serialized(state, config)


def all_backends() -> list[TransactionBackend]:
    return [LinuxOverlayBackend(), MacOSAPFSBackend(), ShadowSnapshotBackend()]


def diagnose_backends(scratch: Path) -> list[dict]:
    report = []
    for backend in all_backends():
        ok, detail = backend.is_available(scratch)
        report.append({
            "name": backend.name,
            "available": ok,
            "pre_exec_isolated": backend.is_pre_exec_isolated,
            "detail": detail,
        })
    return report


def select_backend(scratch: Path, preferred: str = "auto") -> TransactionBackend:
    mapping = {b.name: b for b in all_backends()}
    if preferred != "auto":
        if preferred not in mapping:
            raise ValueError(f"Unknown backend '{preferred}'. Choose from: auto, {', '.join(mapping)}")
        backend = mapping[preferred]
        ok, detail = backend.is_available(scratch)
        if not ok:
            raise RuntimeError(f"Backend '{preferred}' unavailable: {detail}")
        return backend
    for backend in all_backends():
        ok, _ = backend.is_available(scratch)
        if ok:
            return backend
    return ShadowSnapshotBackend()
