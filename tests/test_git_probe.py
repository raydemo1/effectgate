"""Tests for O(touched) lazy Git baseline, batch reader, external sync, and incremental git checks."""
from __future__ import annotations

import subprocess
from pathlib import Path

from effectgate.git_probe import (
    GitBaseline,
    check_saved_in_git_incremental,
    git_blob_oid,
)


def _git(ws: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True, text=True)
    return done.stdout.strip()


def test_pure_python_git_blob_oid_matches_git_hash_object(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    _git(ws, "init", "-q")
    f = ws / "sample.bin"
    payload = b"hello\x00world\nline2\n"
    f.write_bytes(payload)
    expected = _git(ws, "hash-object", "sample.bin")
    assert git_blob_oid(payload) == expected


def test_lazy_baseline_batch_reader_and_external_ide_sync(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "t@t.dev")
    _git(ws, "config", "user.name", "T")
    (ws / ".gitignore").write_text(".env\n*.db\n", encoding="utf-8")
    (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
    (ws / "b.py").write_text("y = 2\n", encoding="utf-8")
    _git(ws, "add", ".")
    _git(ws, "commit", "-qm", "init")

    # Dirty a.py + create ignored .env before capture.
    (ws / "a.py").write_text("x = 1\nx = 2\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")

    base = GitBaseline.capture(ws)
    try:
        assert "a.py" in base.unsaved_status
        assert ".env" in base.protected_assets
        assert base.is_unrecoverable(".env")
        # Lazy batch reader fetches HEAD:a.py cleanly.
        assert base.head_content("a.py") == b"x = 1\n"
        assert base.head_content(".env") is None

        # Simulate external IDE edit mid-session on b.py.
        (ws / "b.py").write_text("y = 99\n", encoding="utf-8")
        added, newly_committed = base.sync_external_changes()
        assert added == 1
        assert newly_committed == []
        assert "b.py" in base.unsaved_status
        assert base.head_content("b.py") == b"y = 2\n"
    finally:
        base.close()


def test_incremental_saved_in_git_detects_stash(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "t@t.dev")
    _git(ws, "config", "user.name", "T")
    (ws / "f.py").write_text("v1\n", encoding="utf-8")
    _git(ws, "add", ".")
    _git(ws, "commit", "-qm", "init")
    (ws / "f.py").write_text("v1\nuncommitted feature\n", encoding="utf-8")

    base = GitBaseline.capture(ws)
    dirty_bytes = (ws / "f.py").read_bytes()
    old_tips = base.git_tips
    _git(ws, "stash", "push", "-q")

    def _inspect(cmd: str) -> tuple[int, str, str]:
        done = subprocess.run(cmd, cwd=ws, shell=True, capture_output=True, text=True, check=False)
        return done.returncode, done.stdout, done.stderr

    saved = check_saved_in_git_incremental(ws, {"f.py": dirty_bytes}, old_tips, _inspect)
    assert saved == {"f.py"}
    base.close()
