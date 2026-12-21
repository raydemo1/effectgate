"""Tests for CASStore, WALManager, crash recovery, and instant rollback."""
from __future__ import annotations

from pathlib import Path

from benchmarks.chaos_crash import run_chaos_suite, workspace_fingerprint
from effectgate.cas import CASStore, WALManager


def test_cas_deduplication_and_restore(tmp_path: Path) -> None:
    cas = CASStore(tmp_path / "cas")
    src = tmp_path / "sample.txt"
    src.write_bytes(b"hello world\n" * 100)

    sha1, size1 = cas.store_file(src)
    sha2, size2 = cas.store_file(src)
    assert sha1 == sha2
    assert size1 == size2 == len(b"hello world\n" * 100)

    dest = tmp_path / "restored" / "sample.txt"
    cas.restore_file(sha1, dest, mode=0o644, mtime_ns=None)
    assert dest.read_bytes() == src.read_bytes()


def test_wal_commit_and_time_travel_rollback(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.txt").write_bytes(b"v1\n")
    (ws / "sub").mkdir()
    (ws / "sub" / "b.txt").write_bytes(b"sub v1\n")
    before = workspace_fingerprint(ws)

    wal = WALManager(tmp_path / "state", ws)
    wal.begin_apply("tx_1", "mutate", ["a.txt", "sub/b.txt", "created.txt"], backend="shadow_snapshot")

    # Apply mutations.
    (ws / "a.txt").write_text("v2\n", encoding="utf-8")
    (ws / "sub" / "b.txt").unlink()
    (ws / "created.txt").write_text("brand new\n", encoding="utf-8")
    wal.mark_state("tx_1", "COMMITTED")

    assert (ws / "a.txt").read_text(encoding="utf-8") == "v2\n"
    assert not (ws / "sub" / "b.txt").exists()
    assert (ws / "created.txt").exists()
    assert wal.origin_bytes("a.txt") == b"v1\n"

    # Instant rollback restores exact pre-image.
    rec = wal.rollback("tx_1")
    assert rec["state"] == "ROLLED_BACK"
    assert workspace_fingerprint(ws) == before


def test_chaos_crash_suite_passes() -> None:
    summary = run_chaos_suite()
    assert summary["passed"] == summary["total"] == 5
