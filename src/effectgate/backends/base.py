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

    def edit_root(self) -> Path:
        """Private workspace where a single text edit can be staged."""
        raise NotImplementedError("This backend cannot stage edits")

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
        ...

    @abstractmethod
    def staged_files(self, real_path: Path) -> Iterator[tuple[Path, Path]]:
        ...

    def pre_bytes(self, rel_path: str) -> bytes | None:
        return None

    def expand_backup_dirs(self, roots: Sequence[Path]) -> tuple[str, ...]:
        """Return workspace-relative dirs whose entire subtree will be physically replaced/deleted."""
        return ()

    def check_external_conflicts(self, effects: Sequence[Effect]) -> list[Path]:
        """Return paths modified externally in the live workspace since session start."""
        return []

    def capture_held_fingerprints(self, effects: Sequence[Effect]) -> None:
        """Record exact live-disk fingerprints of `effects` when transitioning to HELD."""
        return

    def serialize_state(self, held_effects: Sequence[Effect] = ()) -> dict:
        """Serialize staged session metadata so another process can approve/discard it."""
        raise NotImplementedError(f"Backend {self.backend_name} does not support persisted held sessions")

    @classmethod
    def from_serialized(cls, state: dict, config: PolicyConfig) -> TransactionSession:
        raise NotImplementedError(f"Backend {cls.backend_name} does not support persisted held sessions")

    @abstractmethod
    def apply(
        self,
        roots: Sequence[Path],
        *,
        keep: bool = False,
        on_step: Callable[[str], None] | None = None,
    ) -> None:
        ...

    @abstractmethod
    def discard(self) -> None:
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
