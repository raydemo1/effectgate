"""Directory, phase, Git, hook and installer regressions using temporary fixtures."""
import os
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from effectgate import EffectGate
from effectgate.backends import LinuxOverlayBackend
from effectgate.cas import WALManager
from effectgate.hooks import process_pre_tool_use
from effectgate.integrations import install_integration, uninstall_integration


@pytest.fixture
def ws(tmp_path, monkeypatch):
    for key in list(os.environ):
        if key.startswith("GIT_"):
            monkeypatch.delenv(key)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    monkeypatch.setenv("EFFECTGATE_HOME", str(tmp_path / "eg-home"))
    workspace = tmp_path / "ws"
    workspace.mkdir()
    return workspace


@pytest.fixture(params=["shadow_snapshot", pytest.param("linux_overlay", marks=pytest.mark.linux_overlay)])
def backend(request, ws):
    if request.param == "linux_overlay":
        ok, reason = LinuxOverlayBackend().is_available(ws.parent / "probe")
        if not ok:
            pytest.skip(reason)
    return request.param


def gate(ws, backend):
    return EffectGate(ws, state_dir=ws.parent / "state", backend=backend)


def py(code):
    executable = "python" if sys.platform == "win32" else "python3"
    return f'{executable} -c "{code}"'


def git(ws, *args):
    return subprocess.run(["git", "-C", str(ws), *args], capture_output=True, check=True).stdout


def init_git(ws):
    git(ws, "init", "-q")
    git(ws, "config", "user.name", "Reviewer")
    git(ws, "config", "user.email", "local@example.com")
    (ws / ".gitignore").write_text("out/\n*.db\n")
    for i in range(6):
        (ws / f"f{i}").write_text("committed\n")
    git(ws, "add", ".")
    git(ws, "commit", "-qm", "base")


def test_rollback_new_dir_preserves_new_user_file(ws, backend):
    with gate(ws, backend) as g:
        r = g.run("mkdir bundle")
        assert r.state == "COMMITTED" and r.returncode == 0
        extra = ws / "bundle" / "notes.txt"
        extra.write_text("created after commit")
        out = g.rollback(r.tx_id)
        assert out["state"] == "CONFLICT" and extra.exists(), (out["state"], extra.exists())
        forced = g.rollback(r.tx_id, force=True)
        assert forced["state"] == "ROLLED_BACK"
        saved = {img["rel_path"]: img for img in forced["force_backup_images"]}
        assert g.wal.cas.read_bytes(saved["bundle/notes.txt"]["sha256"]) == b"created after commit"


def test_rollback_new_dir_detects_same_size_change(ws, backend):
    with gate(ws, backend) as g:
        r = g.run(py("import os; os.makedirs('d/sub'); open('d/sub/f','w').write('old')"))
        f = ws / "d/sub/f"
        assert r.returncode == 0 and f.read_text() == "old"
        f.write_text("new")
        assert g.rollback(r.tx_id)["state"] == "CONFLICT"
        assert f.read_text() == "new"
        f.write_text("old")
        assert g.rollback(r.tx_id)["state"] == "ROLLED_BACK"
        assert not (ws / "d").exists()


def test_held_dir_detects_nested_update(ws, backend):
    d = ws / "drafts"
    d.mkdir()
    f = d / ".env"
    f.write_text("DEMO=1")
    with gate(ws, backend) as first:
        r = first.run(py("import shutil; shutil.rmtree('drafts')"))
        assert r.state == "HELD" and r.returncode == 0
    f.write_text("DEMO=2")
    with gate(ws, backend) as second:
        out = second.approve(r.tx_id)
        assert not out["approved"] and f.read_text() == "DEMO=2"


def test_approval_does_not_adopt_edit_to_first_phase(ws, backend):
    with gate(ws, backend) as first:
        a = ws / "a"
        r = first.run(py("open('a','w').write('a'); open('b','w').write('b')"), writable=[a])
        assert r.verdict.action == "partial" and a.exists() and not (ws / "b").exists()
    a.write_text("user edit between phases")
    with gate(ws, backend) as second:
        assert not second.approve(r.tx_id)["approved"]
        assert not (ws / "b").exists()
        assert second.rollback(r.tx_id)["state"] == "CONFLICT"
        assert a.exists() and a.read_text() == "user edit between phases"


def test_crash_in_second_phase_only_compensates_that_phase(ws):
    state = ws.parent / "state"
    wal = WALManager(state, ws)
    wal.begin_apply("tx", "write", ["a"], backend="shadow_snapshot")
    (ws / "a").write_text("committed")
    wal.mark_committed("tx")
    wal.begin_apply("tx", "approve", ["b"], backend="shadow_snapshot")
    (ws / "b").write_text("interrupted")
    (ws / "a").write_text("later edit")
    recovered = WALManager(state, ws)
    assert recovered.recover_incomplete() == ["tx"]
    assert not (ws / "b").exists()
    assert (ws / "a").read_text() == "later edit"
    assert recovered.load_wal("tx")["state"] == "COMMITTED"
    assert recovered.rollback("tx")["state"] == "CONFLICT"


@pytest.mark.parametrize("name", ["f0", "new_file"])
def test_staged_only_without_worktree_copy(ws, backend, name):
    init_git(ws)
    f = ws / name
    f.write_text("unique staged version\n")
    git(ws, "add", name)
    staged = git(ws, "show", ":" + name)
    f.unlink()
    with gate(ws, backend) as g:
        r = g.run("git reset -q HEAD -- " + name)
        assert r.returncode == 0
        assert "staged_index_loss" in r.verdict.triggered_rules
        assert git(ws, "show", ":" + name) == staged


def test_late_db_in_large_ignored_dir(ws, backend):
    init_git(ws)
    with gate(ws, backend) as g:
        assert g.run("echo ready").returncode == 0
        d = ws / "out"
        d.mkdir()
        for i in range(1025):
            (d / str(i)).touch()
        nested = d / "records"
        nested.mkdir()
        f = nested / "local.db"
        f.write_bytes(b"demo")
        r = g.run(py("import shutil; shutil.rmtree('out')"))
        assert r.returncode == 0
        assert r.state == "HELD" and f.exists(), r.state
        assert "protected_asset_loss" in r.verdict.triggered_rules


def test_uninstall_no_skill_does_not_delete_user_file(ws):
    f = ws / ".agents/skills/effectgate/SKILL.md"
    f.parent.mkdir(parents=True)
    f.write_text("custom instructions")
    install_integration("codex", workspace=ws, scope="project", with_skill=False)
    uninstall_integration("codex", workspace=ws, scope="project")
    assert f.exists() and f.read_text() == "custom instructions"


def test_shared_skill_and_user_edits_survive_uninstall(ws):
    f = ws / ".agents/skills/effectgate/SKILL.md"
    install_integration("codex", workspace=ws)
    install_integration("cursor", workspace=ws)
    uninstall_integration("codex", workspace=ws)
    assert f.exists()
    f.write_text("customized after install")
    uninstall_integration("cursor", workspace=ws)
    install_integration("codex", workspace=ws)
    assert f.read_text() == "customized after install"


def test_git_status_unavailable_keeps_unsaved_work(ws, backend, monkeypatch):
    from effectgate import git_probe

    init_git(ws)
    f = ws / "f0"
    f.write_text("my only copy\n")
    # Simulate the documented return value on git status timeout or failure.
    monkeypatch.setattr(git_probe, "read_dirty_status", lambda workspace: ({}, False))
    with gate(ws, backend) as g:
        assert g.baseline.status_unknown
        assert g.run("echo ready").state == "COMMITTED"
        r = g.run("git checkout -- f0")
        assert r.returncode == 0
        assert "git_status_unknown" in r.verdict.triggered_rules
        assert f.read_text() == "my only copy\n", r.state


def test_existing_unmarked_toml_entry_stays_valid(ws):
    f = ws / ".codex/config.toml"
    f.parent.mkdir()
    f.write_text('[mcp_servers.effectgate]\ncommand = "my-local-wrapper"\n')
    before = f.read_bytes()
    with pytest.raises(ValueError, match="unmanaged"):
        install_integration("codex", workspace=ws, scope="project", with_skill=False)
    assert f.read_bytes() == before
    assert tomllib.loads(f.read_text())["mcp_servers"]["effectgate"]["command"] == "my-local-wrapper"


@pytest.mark.skipif(sys.platform != "linux", reason="Bash integration")
def test_actual_hook_keeps_redirection_in_transaction(ws, monkeypatch):
    # Use only a benign new output file. Run the hook's actual rewritten command.
    bindir = ws.parent / "bin"
    bindir.mkdir()
    exe = bindir / "effectgate"
    exe.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + ' -m effectgate "$@"\n')
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    command = "printf '%s' 'hello $USER' | cat > 'my report.txt'"
    event = {"tool_name": "Bash", "cwd": str(ws), "tool_input": {"command": command}}
    cmd = process_pre_tool_use(event)["hookSpecificOutput"]["updatedInput"]["command"]
    subprocess.run(["/bin/bash", "-c", cmd], cwd=ws, check=True, capture_output=True)
    report = ws / "my report.txt"
    assert report.read_text() == "hello $USER"
    with EffectGate(ws) as g:
        entry = g.wal.read_audit()[0]
        assert entry["rollback_available"] and entry["command"] == command
        assert g.rollback(entry["tx_id"])["state"] == "ROLLED_BACK"
        assert not report.exists()
