"""Consistency, concurrency, Git evolution, budget, redaction, and Linux overlay regression tests."""
from __future__ import annotations

import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from effectgate import EffectGate
from effectgate.backends import LinuxOverlayBackend
from effectgate.backends import linux_overlay as overlay
from effectgate.backends.snapshot import ShadowSnapshotSession
from effectgate.cli import build_parser
from effectgate.hooks import process_pre_tool_use


def _git(ws: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True).stdout


def _py(code: str) -> str:
    return f'python -c "{code}"'


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    for name in list(os.environ):
        if name.startswith("GIT_"):
            monkeypatch.delenv(name)
    path = tmp_path / "ws"
    path.mkdir()
    return path


@pytest.fixture
def repo(ws: Path) -> Path:
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "demo@example.com")
    _git(ws, "config", "user.name", "Demo")
    (ws / ".gitignore").write_text(".env\n*.db\n", encoding="utf-8")
    for i in range(10):
        (ws / f"f{i}").write_text("original\n" * 10, encoding="utf-8")
    _git(ws, "add", ".")
    _git(ws, "commit", "-qm", "init")
    return ws


def _gate(ws: Path, backend: str = "shadow_snapshot") -> EffectGate:
    return EffectGate(ws, state_dir=ws.parent / "state", backend=backend)


TWO_FILES = _py("open('a','w').write('A'); open('b','w').write('B')")


def test_live_apply_is_not_recovered(ws: Path) -> None:
    seen: list[str] = []

    def open_reader(step: str) -> None:
        seen.append(step)
        if len(seen) == 2:
            with _gate(ws) as other:
                other.wal.read_audit()

    with _gate(ws) as g:
        r = g.run(TWO_FILES, on_commit_step=open_reader)
        assert r.returncode == 0 and r.state == "COMMITTED"
        assert {p.name for p in ws.iterdir()} == {"a", "b"}


def test_partial_approval_retains_first_wal(ws: Path) -> None:
    with _gate(ws) as g:
        r = g.run(TWO_FILES, writable=[ws / "a"])
        assert r.verdict.action == "partial"
        assert g.approve(r.tx_id)["approved"]
        rb = g.rollback(r.tx_id)
        assert rb["state"] == "ROLLED_BACK"
        assert not list(ws.iterdir())


def test_undo_preserves_later_edit(ws: Path) -> None:
    with _gate(ws) as g:
        r = g.run(TWO_FILES)
        assert r.state == "COMMITTED"
        f = ws / "a"
        f.write_text("new user work", encoding="utf-8")
        rb = g.rollback(r.tx_id)
        assert rb["state"] == "CONFLICT"
        assert f.exists() and f.read_text(encoding="utf-8") == "new user work"


def test_interrupted_undo_never_leaves_half_a_transaction(ws: Path) -> None:
    seen: list[str] = []

    def interrupt(step: str) -> None:
        seen.append(step)
        if len(seen) == 2:
            raise RuntimeError("simulated interruption")

    with _gate(ws) as g:
        r = g.run(TWO_FILES)
        with pytest.raises(RuntimeError, match="simulated interruption"):
            g.wal.rollback(r.tx_id, on_step=interrupt)
    with _gate(ws) as other:
        wal_rec = other.wal.load_wal(r.tx_id)
        assert wal_rec is not None
        state = wal_rec["state"]
        names = {p.name for p in ws.iterdir()}
        assert (state, names) in [("COMMITTED", {"a", "b"}), ("ROLLED_BACK", set())]


def test_echo_cannot_reverse_concurrent_ide_edit(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = repo / "f1"
    original_run = ShadowSnapshotSession.run

    def interleave(self: ShadowSnapshotSession, *args: object, **kwargs: object):
        result = original_run(self, *args, **kwargs)  # type: ignore[arg-type]
        f.write_text(f.read_text(encoding="utf-8") + "# IDE change\n", encoding="utf-8")
        return result

    monkeypatch.setattr(ShadowSnapshotSession, "run", interleave)
    with _gate(repo) as g:
        assert g.run("echo test").returncode == 0
        assert "# IDE change" in f.read_text(encoding="utf-8")


def test_head_cache_after_commit(repo: Path) -> None:
    f = repo / "f1"
    f.write_text(f.read_text(encoding="utf-8") + "# major implementation line that will be saved later\n", encoding="utf-8")
    with _gate(repo) as g:
        assert g.run('echo "# more implementation" >> f1').state == "COMMITTED"
        r = g.run("git add f1 && git commit -qm new")
        assert r.returncode == 0 and r.state == "COMMITTED"
        f.write_text(f.read_text(encoding="utf-8") + "# IDE change\n", encoding="utf-8")
        r = g.run("git checkout -- f1")
        assert r.returncode == 0
        assert "# IDE change" in f.read_text(encoding="utf-8")


def test_new_ignored_asset(repo: Path) -> None:
    with _gate(repo) as g:
        assert g.run("echo hello").returncode == 0
        f = repo / ".env"
        f.write_text("MOCK=TEST", encoding="utf-8")
        r = g.run(_py("import os; os.remove('.env')"))
        assert r.returncode == 0
        assert r.state == "HELD" and f.exists()


def test_staged_only_edit(repo: Path) -> None:
    f = repo / "f1"
    before = f.read_text(encoding="utf-8")
    f.write_text("staged only\n", encoding="utf-8")
    _git(repo, "add", "f1")
    f.write_text(before, encoding="utf-8")
    blob = _git(repo, "show", ":f1")
    with _gate(repo) as g:
        r = g.run("git reset -q HEAD -- f1")
        assert r.returncode == 0
        assert r.state == "HELD"
        assert _git(repo, "show", ":f1") == blob


def test_large_protected_db(ws: Path) -> None:
    f = ws / "local.db"
    with f.open("wb") as fh:
        fh.truncate((64 << 20) + 1)
    with _gate(ws) as g:
        r = g.run(_py("open('local.db','wb').close()"))
        assert r.returncode == 0
        assert r.state == "HELD" and f.stat().st_size > 0


def test_no_secret_in_audit(ws: Path) -> None:
    (ws / ".env").write_text("KEY=DEMO_REDACT_ME\n", encoding="utf-8")
    with _gate(ws) as g:
        r = g.run(_py("open('.env','w').write('KEY=demo2')"))
        assert r.state == "HELD"
        assert "DEMO_REDACT_ME" not in g.wal.audit_path.read_text(encoding="utf-8")


def test_hook_output_parses(ws: Path) -> None:
    result = process_pre_tool_use(dict(tool_name="Bash", cwd=str(ws), tool_input=dict(command="git status")))
    args = shlex.split(result["hookSpecificOutput"]["updatedInput"]["command"])
    assert build_parser().parse_args(args[1:]).subcommand == "run"


@pytest.fixture
def linux(ws: Path) -> Path:
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux only")
    ok, reason = LinuxOverlayBackend().is_available(ws.parent / "scratch")
    if not ok:
        pytest.skip(reason)
    return ws


@pytest.mark.linux_overlay
def test_opaque_dir_replacement_failure(linux: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sub = linux / "sub"
    sub.mkdir()
    before = {"x": "unchanged\n", "y": "before\n", "z": "more\n"}
    for name, data in before.items():
        (sub / name).write_text(data, encoding="utf-8")
    original = overlay._move_entry

    def interrupt(src: Path, dst: Path) -> None:
        if dst == sub:
            raise RuntimeError("simulated move error")
        original(src, dst)

    monkeypatch.setattr(overlay, "_move_entry", interrupt)
    with _gate(linux, "linux_overlay") as g:
        with pytest.raises(RuntimeError, match="simulated move error"):
            g.run("rm -r sub; mkdir sub; echo unchanged > sub/x; echo next > sub/y; echo more > sub/z")
    assert {p.name: p.read_text(encoding="utf-8") for p in sub.glob("*")} == before


@pytest.mark.linux_overlay
def test_directory_mode_has_undo(linux: Path) -> None:
    sub = linux / "sub"
    sub.mkdir()
    sub.chmod(0o755)
    with _gate(linux, "linux_overlay") as g:
        r = g.run("chmod 700 sub")
        assert r.returncode == 0
        if r.rollback_available:
            g.rollback(r.tx_id)
        assert stat.S_IMODE(sub.stat().st_mode) == 0o755


@pytest.mark.linux_overlay
def test_held_granted_write(linux: Path) -> None:
    grant = linux.parent / "grant"
    grant.mkdir()
    (linux / ".env").write_text("DUMMY\n", encoding="utf-8")
    with _gate(linux, "linux_overlay") as g:
        r = g.run("echo record > " + shlex.quote(str(grant / "out")) + "; rm .env", grants=[grant])
        assert r.returncode == 0 and r.state == "HELD"
        assert not (grant / "out").exists()


@pytest.mark.linux_overlay
def test_read_only_tmp_workspace(linux: Path) -> None:
    if Path("/tmp") not in linux.parents:
        pytest.skip("Requires a workspace in /tmp")
    (linux / "keep.txt").write_text("hello\n", encoding="utf-8")
    with _gate(linux, "linux_overlay") as g:
        r = g.run("cat keep.txt", read_only=True)
        assert r.returncode == 0 and r.stdout == "hello\n"
