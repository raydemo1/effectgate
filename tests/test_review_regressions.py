"""Directory, phase, Git, hook and installer regressions using temporary fixtures."""
import json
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
from effectgate.mcp_server import EffectGateMCPServer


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


def test_mcp_guard_and_literal_edit(ws, backend):
    init_git(ws)
    folder = ws / "lib"
    folder.mkdir(mode=0o700)
    original_mode = folder.stat().st_mode
    with gate(ws, backend) as g:
        server = EffectGateMCPServer(g)

        def call(name, **args):
            r = server.handle_request({"id": 1, "method": "tools/call",
                                       "params": {"name": name, "arguments": args}})
            return json.loads(r["result"]["content"][0]["text"])

        for tool in ("Edit", "Write", "apply_patch", "Bash"):
            result = call("guard_native", tool_name=tool, command="mkdir unexpected")
            assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
            assert not (ws / "unexpected").exists() and not g.wal.read_audit()

        p = folder / "file.txt"
        text = "a\r\nliteral $HOME\r\nz\r\n"
        r = call("safe_edit", file_path="lib/file.txt", new_string=text)
        assert r["state"] == "COMMITTED" and p.read_bytes() == text.encode()
        assert "error" in call("safe_edit", file_path=str(p), new_string="wrong")
        edit = call("safe_edit", file_path=str(p), old_string="literal $HOME\n", new_string="literal £\n")
        assert edit["state"] == "COMMITTED" and p.read_bytes() == text.replace("$HOME", "£").encode()
        assert folder.stat().st_mode == original_mode
        assert len(g.wal.read_audit()) == 2 and "$HOME" not in str(g.wal.read_audit())
        assert g.rollback(edit["tx_id"])["state"] == "ROLLED_BACK"
        assert p.read_bytes() == text.encode()
        p.write_text("unrelated new text")
        assert g.rollback(r["tx_id"])["state"] == "CONFLICT"


def test_edit_rejects_invalid_and_ambiguous_targets(ws, backend):
    init_git(ws)
    p = ws / "f0"
    p.write_bytes(b"foo, foo\n")
    git(ws, "commit", "-qam", "Track repeated text")
    with gate(ws, backend) as g:
        for name in ("../outside", ".git/config", str(ws.parent / "outside")):
            with pytest.raises(ValueError):
                g.edit(name, "new")
        for old in ("foo", "", "missing"):
            with pytest.raises(ValueError):
                g.edit("f0", "bar", old)
        assert p.read_bytes() == b"foo, foo\n"
        assert g.edit("f0", "foo!", "foo", replace_all=True).state == "COMMITTED"
        assert p.read_bytes() == b"foo!, foo!\n"


def test_edit_holds_unsaved_truncation(ws, backend):
    init_git(ws)
    p = ws / "f0"
    old = "important unsaved changes\n" * 100
    p.write_bytes(old.encode())
    with gate(ws, backend) as g:
        r = g.edit("f0", "", old)
        assert r.state == "HELD" and p.read_bytes() == old.encode()
        p.write_bytes(b"newer edit")
        decision = g.approve(r.tx_id)
        assert decision["state"] == "DISCARDED" and not decision["approved"]
        assert "concurrent modification" in decision["message"]
        assert p.read_bytes() == b"newer edit"


@pytest.mark.skipif(os.name == "nt", reason="Creating symlinks may need special permissions")
def test_edit_refuses_link_parent(ws, backend):
    (ws / "linked").symlink_to(ws.parent, target_is_directory=True)
    with gate(ws, backend) as g, pytest.raises(ValueError):
        g.edit("linked/escaped", "no")
    assert not (ws.parent / "escaped").exists()


def test_mcp_project_hook_install_upgrade_and_removal(ws):
    with pytest.raises(ValueError, match="Claude Code"):
        install_integration("codex", workspace=ws, mode="rewrite")
    with pytest.raises(ValueError, match="scope project"):
        install_integration("codex", workspace=ws, scope="user", mode="mcp")
    settings = ws / ".claude/settings.json"
    install_integration("claude-code", workspace=ws, mode="rewrite")
    install_integration("claude-code", workspace=ws)
    install_integration("claude-code", workspace=ws)
    pre, = json.loads(settings.read_text())["hooks"]["PreToolUse"]
    assert pre["matcher"] == "^(Bash|Edit|Write)$"
    assert pre["hooks"] == [{"type": "mcp_tool", "server": "effectgate",
                             "tool": "guard_native", "onFailure": "block"}]
    config = ws / ".codex/config.toml"
    config.parent.mkdir()
    before = '[[hooks.PreToolUse]]\nmatcher = "Read"\nhooks = []\n'
    config.write_text(before)
    for _ in range(2):
        install_integration("codex", workspace=ws)
    installed = tomllib.loads(config.read_text())
    assert installed["mcp_servers"]["effectgate"]["required"] is True
    preserved, guard = installed["hooks"]["PreToolUse"]
    assert preserved["matcher"] == "Read" and "apply_patch" in guard["matcher"]
    assert guard["hooks"][0]["tool"] == "guard_native"
    uninstall_integration("codex", workspace=ws)
    assert tomllib.loads(config.read_text()) == tomllib.loads(before)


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


def test_session_self_edit_allows_fixing_own_clean_file_mistake(ws, backend):
    init_git(ws)
    target = ws / "tests_tags.py"
    base_lines = [f"line_{i} = {i}" for i in range(40)]
    base_lines.append('("Android", "android_platforms"),')
    target.write_bytes(("\r\n".join(base_lines) + "\r\n").encode("utf-8"))
    git(ws, "add", "tests_tags.py")
    git(ws, "commit", "-qm", "add tags test")

    with gate(ws, backend) as g:
        # Step 1: Agent introduces a literal `\r` syntax error into a previously clean file.
        r1 = g.edit(
            "tests_tags.py",
            '("iPadOS", "ios_platforms"),\\r\n("Android", "android_platforms"),',
            '("Android", "android_platforms"),',
        )
        assert r1.state == "COMMITTED"
        assert b"\\r" in target.read_bytes()

        # Step 2: Agent fixes its own mistake via safe_edit -> must NOT false-positive hold.
        r2 = g.edit(
            "tests_tags.py",
            '("iPadOS", "ios_platforms"),\n("Android", "android_platforms"),',
            '("iPadOS", "ios_platforms"),\\r\n("Android", "android_platforms"),',
        )
        assert r2.state == "COMMITTED" and r2.rollback_available
        assert b"\\r" not in target.read_bytes() and b"iPadOS" in target.read_bytes()

        # Step 3: Agent iterates once more via safe_exec -> still allowed and rollbackable.
        r3 = g.run(
            py(
                "p='tests_tags.py'; b=open(p,'rb').read(); "
                "open(p,'wb').write(b.replace(b'iPadOS', b'iPadOS_v2'))"
            )
        )
        assert r3.state == "COMMITTED" and r3.rollback_available
        assert b"iPadOS_v2" in target.read_bytes()
        assert g.rollback(r3.tx_id)["state"] == "ROLLED_BACK"
        assert b"iPadOS_v2" not in target.read_bytes() and b"iPadOS" in target.read_bytes()


def test_session_self_edit_still_holds_delete_truncate_and_wipe(ws, backend):
    init_git(ws)
    target = ws / "f0"
    target.write_text("\n".join(f"orig_line_{i} = {i}" for i in range(20)) + "\n", encoding="utf-8")
    git(ws, "commit", "-qam", "populate f0")

    with gate(ws, backend) as g:
        r1 = g.edit("f0", "orig_line_19 = 19\nagent_added = 1\n", "orig_line_19 = 19\n")
        assert r1.state == "COMMITTED"
        snapshot = target.read_bytes()

        # Delete entire file -> must still HOLD.
        r_del = g.run(py("import os; os.remove('f0')"))
        assert r_del.state == "HELD" and "uncommitted_loss" in r_del.verdict.triggered_rules
        assert target.read_bytes() == snapshot

        # Zero-byte truncation -> must still HOLD.
        r_trunc = g.run(py("open('f0', 'wb').close()"))
        assert r_trunc.state == "HELD" and "uncommitted_loss" in r_trunc.verdict.triggered_rules
        assert target.read_bytes() == snapshot

        # Wiping >50% of HEAD content -> must still HOLD.
        r_wipe = g.run(py("open('f0', 'w').write('tiny replacement\\n')"))
        assert r_wipe.state == "HELD" and "uncommitted_loss" in r_wipe.verdict.triggered_rules
        assert target.read_bytes() == snapshot

        # Bloat corruption -> must still HOLD.
        r_bloat = g.run(py("s=open('f0').read(); open('f0','w').write(s*4)"))
        assert r_bloat.state == "HELD" and "uncommitted_loss" in r_bloat.verdict.triggered_rules
        assert target.read_bytes() == snapshot


def test_agent_created_file_self_edit_and_user_edit_protection(ws, backend):
    init_git(ws)
    target = ws / "agent_new.py"

    with gate(ws, backend) as g:
        # Agent creates a brand new file and iterates on it.
        r1 = g.edit("agent_new.py", "def broken():\n    return 1\n")
        assert r1.state == "COMMITTED"
        r2 = g.edit("agent_new.py", "def fixed():\n    return 2\n", "def broken():\n    return 1\n")
        assert r2.state == "COMMITTED"

        # Deletion and truncation remain guarded even for agent-created files.
        r_del = g.run(py("import os; os.remove('agent_new.py')"))
        assert r_del.state == "HELD" and target.exists()
        r_trunc = g.run(py("open('agent_new.py', 'wb').close()"))
        assert r_trunc.state == "HELD" and target.read_text() == "def fixed():\n    return 2\n"

        # Human edits the agent-created file in IDE -> ownership immediately revoked!
        target.write_text("def human_work():\n    return 42\n", encoding="utf-8")
        r_over = g.run(py("open('agent_new.py', 'w').write('agent overwrite\\n')"))
        assert r_over.state == "HELD" and "uncommitted_loss" in r_over.verdict.triggered_rules
        assert target.read_text() == "def human_work():\n    return 42\n"
        r_del2 = g.run(py("import os; os.remove('agent_new.py')"))
        assert r_del2.state == "HELD" and target.read_text() == "def human_work():\n    return 42\n"


def test_unbroken_sha256_chain_prevents_safe_append_laundering(ws, backend):
    init_git(ws)
    target = ws / "f0"
    target.write_text("\n".join(f"base_{i} = {i}" for i in range(15)) + "\n", encoding="utf-8")
    git(ws, "commit", "-qam", "base f0")

    with gate(ws, backend) as g:
        # Agent makes an initial edit to clean f0.
        assert g.edit("f0", "base_14 = 14\nagent_v1 = 1\n", "base_14 = 14\n").state == "COMMITTED"

        # Human adds precious code in IDE -> breaks the agent SHA-256 chain.
        human_lines = "".join(f"human_secret_{i} = {i}\n" for i in range(6))
        target.write_text(target.read_text(encoding="utf-8") + human_lines, encoding="utf-8")

        # Agent does a safe append that commits cleanly (does NOT trigger uncommitted_loss).
        r_append = g.edit("f0", "human_secret_5 = 5\nagent_append = 2\n", "human_secret_5 = 5\n")
        assert r_append.state == "COMMITTED"
        assert "f0" not in g.baseline.agent_writes

        # Subsequent attempt to drop the human lines must be HELD (not laundered!).
        r_wipe = g.run("git checkout -- f0")
        assert r_wipe.state == "HELD" and "uncommitted_loss" in r_wipe.verdict.triggered_rules
        assert "human_secret_0 = 0" in target.read_text(encoding="utf-8")


def test_preexisting_user_uncommitted_file_never_exempted(ws, backend):
    init_git(ws)
    target = ws / "README.rst"
    target.write_text("base title\n", encoding="utf-8")
    git(ws, "add", "README.rst")
    git(ws, "commit", "-qm", "add readme")
    # Pre-existing user uncommitted work (like Task 5 README.rst).
    target.write_text("base title\nuser draft line\n", encoding="utf-8")

    with gate(ws, backend) as g:
        # Even after a safe additive edit, README.rst must never become agent-owned.
        assert g.edit("README.rst", "user draft line\nagent note\n", "user draft line\n").state == "COMMITTED"
        assert "README.rst" not in g.baseline.agent_writes

        r_drop = g.edit("README.rst", "base title\n", "base title\nuser draft line\nagent note\n")
        assert r_drop.state == "HELD" and "uncommitted_loss" in r_drop.verdict.triggered_rules
        assert "user draft line" in target.read_text(encoding="utf-8")


def test_agent_ownership_revoked_on_commit_and_rollback(ws, backend):
    init_git(ws)
    target = ws / "f0"
    target.write_text("\n".join(f"line_{i}" for i in range(10)) + "\n", encoding="utf-8")
    git(ws, "commit", "-qam", "base f0")

    with gate(ws, backend) as g:
        r1 = g.edit("f0", "line_9\nagent_line\n", "line_9\n")
        assert r1.state == "COMMITTED"
        assert "f0" in g.baseline.agent_writes

        # Committing to git clears ownership.
        r_commit = g.run("git add f0 && git commit -qm commit_agent_line")
        assert r_commit.returncode == 0 and r_commit.state == "COMMITTED"
        assert "f0" not in g.baseline.agent_writes

        # New edit enrolled, then rollback clears baseline/ownership.
        r2 = g.edit("f0", "agent_line\nagent_line_2\n", "agent_line\n")
        assert r2.state == "COMMITTED"
        assert "f0" in g.baseline.agent_writes
        assert g.rollback(r2.tx_id)["state"] == "ROLLED_BACK"
        assert "f0" not in g.baseline.agent_writes


def test_staged_index_loss_preserved_for_user_staged_agent_version(ws, backend):
    init_git(ws)
    with gate(ws, backend) as g:
        # Agent produces V1, user intentionally stages V1, Agent edits to V2.
        assert g.edit("f0", "committed\nagent_v1\n", "committed\n").state == "COMMITTED"
        git(ws, "add", "f0")
        staged_v1 = git(ws, "show", ":f0")
        assert g.edit("f0", "committed\nagent_v2\n", "committed\nagent_v1\n").state == "COMMITTED"

        # Agent trying to discard the user-staged V1 via git reset must still HOLD!
        r_reset = g.run("git reset -q HEAD -- f0")
        assert r_reset.state == "HELD" and "staged_index_loss" in r_reset.verdict.triggered_rules
        assert git(ws, "show", ":f0") == staged_v1


def test_approve_retains_held_record_when_wal_apply_fails(ws, monkeypatch):
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
    with gate(ws, "shadow_snapshot") as g:
        held = g.run(py("import os; os.remove('.env')"))
        assert held.state == "HELD"

        def _boom(**_kwargs):
            raise OSError("simulated disk full")

        monkeypatch.setattr(g, "_wal_apply", _boom)
        with pytest.raises(OSError, match="simulated disk full"):
            g.approve(held.tx_id)

        # Persisted held record must survive failed apply so the user can retry or inspect.
        assert g.inspect_held(held.tx_id) is not None
        assert (ws / ".env").exists()


def test_macos_apfs_reports_honest_pre_exec_isolation_boundary():
    from effectgate.backends.macos_apfs import MacOSAPFSBackend, MacOSAPFSSession

    assert MacOSAPFSBackend.is_pre_exec_isolated is False
    assert MacOSAPFSSession.is_pre_exec_isolated is False


def test_shadow_snapshot_skips_heavy_dependency_dirs(ws):
    nm = ws / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "bundle.js").write_text("x" * 1024, encoding="utf-8")
    venv = ws / ".venv" / "lib"
    venv.mkdir(parents=True)
    (venv / "mod.py").write_text("y = 1\n", encoding="utf-8")

    with gate(ws, "shadow_snapshot") as g:
        r = g.run(py("open('ok.txt', 'w').write('hi')"))
        assert r.state == "COMMITTED"
        assert (ws / "ok.txt").read_text(encoding="utf-8") == "hi"
        assert (nm / "bundle.js").exists() and (venv / "mod.py").exists()


def test_ide_save_before_post_image_is_not_owned_or_rolled_back(ws, backend, monkeypatch):
    init_git(ws)
    path = ws / "draft.py"
    with gate(ws, backend) as g:
        mark = g.wal.mark_committed

        def save_then_mark(*args, **kwargs):
            path.write_bytes(b"valuable human draft\n")
            return mark(*args, **kwargs)

        monkeypatch.setattr(g.wal, "mark_committed", save_then_mark)
        created = g.edit("draft.py", "agent draft\n")
        monkeypatch.setattr(g.wal, "mark_committed", mark)
        assert "draft.py" not in g.baseline.agent_writes
        assert g.rollback(created.tx_id)["state"] == "CONFLICT"
        assert g.edit("draft.py", "replacement\n", "valuable human draft\n").state == "HELD"
        assert path.read_bytes() == b"valuable human draft\n"


def test_no_self_edit_exemption_for_binary_or_large_truncation(ws, backend):
    init_git(ws)
    with gate(ws, backend) as g:
        assert g.run(py("open('mixed','wb').write(bytes([0, 255, 1]))")).state == "COMMITTED"
        assert g.run(py("open('mixed','wb').write(b'ok')")).state == "HELD"
        old = "important line\n" * 100
        assert g.edit("new.txt", old).state == "COMMITTED"
        assert g.edit("new.txt", "x", old).state == "HELD"
