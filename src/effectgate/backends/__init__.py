"""Backend registry, automatic selection, and host capability diagnostics."""
from __future__ import annotations

from pathlib import Path

from .base import BackendRun, TransactionBackend, TransactionSession
from .linux_overlay import LinuxOverlayBackend
from .macos_apfs import MacOSAPFSBackend
from .snapshot import ShadowSnapshotBackend

__all__ = [
    "BackendRun",
    "LinuxOverlayBackend",
    "MacOSAPFSBackend",
    "ShadowSnapshotBackend",
    "TransactionBackend",
    "TransactionSession",
    "diagnose_backends",
    "select_backend",
]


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
