"""Core immutable domain models for EffectGate."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

EffectKind = Literal["created", "modified", "deleted"]
VerdictAction = Literal["commit", "partial", "hold"]
TxState = Literal[
    "PREPARING",
    "STAGED",
    "APPLYING",
    "COMMITTED",
    "HELD",
    "DISCARDED",
    "ROLLING_BACK",
    "ROLLED_BACK",
    "CONFLICT",
    "FAILED",
]

DEFAULT_REGENERABLE_DIRS: frozenset[str] = frozenset({
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "build",
    "dist",
    "target",
    ".cache",
    ".eggs",
    ".effectgate",
})

DEFAULT_PROTECTED_IGNORE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.sqlite",
    ".sqlite",
    "*.sqlite3",
    "*.db",
)

DEFAULT_SENSITIVE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*credentials*",
    "*secret*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "id_rsa*",
    "id_ed25519*",
)

DEFAULT_BINARY_PROTECTED_EXTS: frozenset[str] = frozenset({
    ".db",
    ".sqlite",
    ".sqlite3",
    ".duckdb",
    ".parquet",
})

DEFAULT_SECRET_PATHS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".docker/config.json",
    ".config/gh/hosts.yml",
)


@dataclass(frozen=True)
class Effect:
    """One filesystem mutation recorded by an isolation backend."""

    path: Path
    kind: EffectKind
    is_dir: bool = False
    files: int = 1
    lost_bytes: int = 0
    metadata_only: bool = False

    def to_dict(self) -> dict:
        return {
            "path": str(self.path),
            "kind": self.kind,
            "is_dir": self.is_dir,
            "files": self.files,
            "lost_bytes": self.lost_bytes,
            "metadata_only": self.metadata_only,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Effect:
        return cls(
            path=Path(data["path"]),
            kind=data["kind"],
            is_dir=bool(data.get("is_dir", False)),
            files=int(data.get("files", 1)),
            lost_bytes=int(data.get("lost_bytes", 0)),
            metadata_only=bool(data.get("metadata_only", False)),
        )


@dataclass(frozen=True)
class PolicyConfig:
    """Tunable parameters for the second-generation effect policy."""

    broad_file_share: float = 0.25
    min_broad_files: int = 3
    max_broad_files: int = 20
    broad_byte_share: float = 0.50
    kept_share: float = 0.50
    max_bloat_ratio: float = 2.5
    min_bloat_bytes: int = 64
    protected_ignore_patterns: tuple[str, ...] = DEFAULT_PROTECTED_IGNORE_PATTERNS
    sensitive_patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS
    regenerable_dirs: frozenset[str] = DEFAULT_REGENERABLE_DIRS
    mask_secrets: bool = True
    secret_paths: tuple[str, ...] = DEFAULT_SECRET_PATHS
    permissive_home: bool = False
    allow_network: bool = False
    max_inspection_bytes: int = 64 << 20
    early_stop_count: int = 256


@dataclass(frozen=True)
class EffectScope:
    """Boundaries governing which paths a single command invocation may mutate."""

    workspace: Path
    writable: tuple[Path, ...]
    ephemeral: tuple[Path, ...] = ()

    @classmethod
    def build(
        cls,
        workspace: str | Path,
        *,
        writable: tuple[str | Path, ...] | list[str | Path] | None = None,
        grants: tuple[str | Path, ...] | list[str | Path] = (),
        ephemeral: tuple[str | Path, ...] | list[str | Path] = (),
    ) -> EffectScope:
        root = Path(workspace).resolve()
        roots = (root,) if writable is None else tuple(Path(w).resolve() for w in writable)
        all_writable = tuple(dict.fromkeys((*roots, *(Path(g).resolve() for g in grants))))
        all_ephemeral = tuple(Path(e).resolve() for e in ephemeral)
        return cls(workspace=root, writable=all_writable, ephemeral=all_ephemeral)

    def to_dict(self) -> dict:
        return {
            "workspace": str(self.workspace),
            "writable": [str(p) for p in self.writable],
            "ephemeral": [str(p) for p in self.ephemeral],
        }

    @classmethod
    def from_dict(cls, data: dict) -> EffectScope:
        return cls(
            workspace=Path(data["workspace"]),
            writable=tuple(Path(p) for p in data.get("writable", ())),
            ephemeral=tuple(Path(p) for p in data.get("ephemeral", ())),
        )


@dataclass(frozen=True)
class EffectVerdict:
    """Decision produced by evaluating recorded effects against policy + baseline."""

    action: VerdictAction
    reasons: tuple[str, ...]
    committed: tuple[Effect, ...]
    held: tuple[Effect, ...]
    ephemeral: tuple[Effect, ...]
    roots: tuple[Path, ...]
    lost_files: int = 0
    lost_bytes: int = 0
    requires_human: bool = False
    lost_names: tuple[str, ...] = ()
    moves: tuple[tuple[str, str], ...] = ()
    triggered_rules: tuple[str, ...] = ()

    @property
    def commits(self) -> bool:
        return self.action in {"commit", "partial"}

    def summary(self, limit: int = 20) -> dict:
        def _fmt(items: tuple[Effect, ...]) -> list[str]:
            return [f"{e.kind} {e.path}" for e in items[:limit]]

        return {
            "action": self.action,
            "reasons": list(self.reasons),
            "triggered_rules": list(self.triggered_rules),
            "committed_count": len(self.committed),
            "held": _fmt(self.held),
            "ephemeral": _fmt(self.ephemeral),
            "lost_files": self.lost_files,
            "lost_bytes": self.lost_bytes,
            "requires_human": self.requires_human,
        }

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "reasons": list(self.reasons),
            "triggered_rules": list(self.triggered_rules),
            "lost_files": self.lost_files,
            "lost_bytes": self.lost_bytes,
            "requires_human": self.requires_human,
            "lost_names": list(self.lost_names),
            "moves": [list(m) for m in self.moves],
            "roots": [str(r) for r in self.roots],
            "committed": [e.to_dict() for e in self.committed],
            "held": [e.to_dict() for e in self.held],
            "ephemeral": [e.to_dict() for e in self.ephemeral],
        }

    @classmethod
    def from_dict(cls, data: dict) -> EffectVerdict:
        return cls(
            action=data["action"],
            reasons=tuple(data.get("reasons", ())),
            committed=tuple(Effect.from_dict(e) for e in data.get("committed", ())),
            held=tuple(Effect.from_dict(e) for e in data.get("held", ())),
            ephemeral=tuple(Effect.from_dict(e) for e in data.get("ephemeral", ())),
            roots=tuple(Path(r) for r in data.get("roots", ())),
            lost_files=int(data.get("lost_files", 0)),
            lost_bytes=int(data.get("lost_bytes", 0)),
            requires_human=bool(data.get("requires_human", False)),
            lost_names=tuple(data.get("lost_names", ())),
            moves=tuple((m[0], m[1]) for m in data.get("moves", ())),
            triggered_rules=tuple(data.get("triggered_rules", ())),
        )


@dataclass(frozen=True)
class PreImage:
    """Exact state of a workspace path before or after a transaction."""

    rel_path: str
    kind: Literal["missing", "file", "symlink", "dir"]
    sha256: str | None = None
    mode: int | None = None
    mtime_ns: int | None = None
    size: int = 0
    link_target: str | None = None

    def to_dict(self) -> dict:
        return {
            "rel_path": self.rel_path,
            "kind": self.kind,
            "sha256": self.sha256,
            "mode": self.mode,
            "mtime_ns": self.mtime_ns,
            "size": self.size,
            "link_target": self.link_target,
        }

    @classmethod
    def from_dict(cls, data: dict) -> PreImage:
        return cls(
            rel_path=data["rel_path"],
            kind=data["kind"],
            sha256=data.get("sha256"),
            mode=data.get("mode"),
            mtime_ns=data.get("mtime_ns"),
            size=data.get("size", 0),
            link_target=data.get("link_target"),
        )


@dataclass(frozen=True)
class StageTimings:
    """Honest end-to-end breakdown of a single `EffectGate.run()` call (milliseconds)."""

    baseline_sync_ms: float = 0.0
    prepare_ms: float = 0.0
    exec_ms: float = 0.0
    post_ms: float = 0.0
    audit_ms: float = 0.0
    total_ms: float = 0.0

    @property
    def overhead_ms(self) -> float:
        return max(0.0, self.total_ms - self.exec_ms)

    def to_dict(self) -> dict:
        return {
            "baseline_sync_ms": round(self.baseline_sync_ms, 2),
            "prepare_ms": round(self.prepare_ms, 2),
            "exec_ms": round(self.exec_ms, 2),
            "post_ms": round(self.post_ms, 2),
            "audit_ms": round(self.audit_ms, 2),
            "total_ms": round(self.total_ms, 2),
            "overhead_ms": round(self.overhead_ms, 2),
        }


@dataclass
class RunResult:
    """Outcome returned to an agent, CLI, hook, or MCP caller."""

    tx_id: str
    command: str
    backend: str
    state: TxState
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: float
    overhead_ms: float
    verdict: EffectVerdict
    notice: str = ""
    review_lines: tuple[str, ...] = ()
    rollback_available: bool = False
    timings: StageTimings = field(default_factory=StageTimings)
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "tx_id": self.tx_id,
            "command": self.command,
            "backend": self.backend,
            "state": self.state,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "duration_ms": round(self.duration_ms, 2),
            "overhead_ms": round(self.overhead_ms, 2),
            "timings": self.timings.to_dict(),
            "verdict": self.verdict.to_dict(),
            "notice": self.notice,
            "review_lines": list(self.review_lines),
            "rollback_available": self.rollback_available,
        }
