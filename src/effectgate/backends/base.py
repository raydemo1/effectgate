"""Abstract backend interface for EffectGate execution isolation."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..models import Effect, PolicyConfig


@dataclass(frozen=True)
class BackendRun:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: float


class TransactionSession(ABC):
    """One isolated command execution and its staged filesystem effects."""

    backend_name: str = "unknown"
    is_pre_exec_isolated: bool = False

    @abstractmethod
    def run(
        self,
        command: str,
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        read_only: bool = False,
    ) -> BackendRun:
        ...

    @abstractmethod
    def inspect(
        self,
        command: str,
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> tuple[int, str, str]:
        """Run a read-only inspection command against the post-transaction view."""
        ...

    @abstractmethod
    def extract_effects(self, *, early_stop_count: int = 256) -> tuple[Effect, ...]:
        ...

    @abstractmethod
    def staged_path(self, real_path: Path) -> Path | None:
        """Return staged copy path for `real_path` if modified/created, else None."""
        ...

    @abstractmethod
    def staged_files(self, real_path: Path) -> Iterator[tuple[Path, Path]]:
        """Yield (real_path, staged_path) for regular files staged at/under `real_path`."""
        ...

    def pre_bytes(self, rel_path: str) -> bytes | None:
        """Optional pre-command content lookup (used by post-exec snapshot backend)."""
        return None

    @abstractmethod
    def apply(
        self,
        roots: Sequence[Path],
        *,
        keep: bool = False,
        on_step: Callable[[str], None] | None = None,
    ) -> None:
        """Apply staged changes under `roots` to the real workspace."""
        ...

    @abstractmethod
    def discard(self) -> None:
        """Release temporary layers / staging storage."""
        ...


class TransactionBackend(ABC):
    """Factory creating isolated TransactionSession instances."""

    name: str
    is_pre_exec_isolated: bool

    @abstractmethod
    def is_available(self, scratch: Path) -> tuple[bool, str]:
        ...

    @abstractmethod
    def create_session(
        self,
        *,
        workspace: Path,
        scratch: Path,
        config: PolicyConfig,
        session_cache_dir: Path | None = None,
        private_tmp: Path | None = None,
        writable_grants: Sequence[Path] = (),
    ) -> TransactionSession:
        ...
