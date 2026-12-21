"""Cross-process HELD/approve/rollback, grants WAL, Linux conflicts, and plugin installer tests."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

import pytest

from effectgate import EffectGate
from effectgate.backends import LinuxOverlayBackend
from effectgate.cli import main as cli_main
from effectgate.hooks import process_pre_tool_use
from effectgate.integrations import (
    EFFECTGATE_SKILL_MD,
    detect_integrations,
    install_integration,
    uninstall_integration,
)
from effectgate.mcp_server import EffectGateMCPServer


def _git(ws: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True)


def _run_cli(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    cur_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src_dir + (os.pathsep + cur_pp if cur_pp else "")
    return subprocess.run(
        [sys.executable, "-m", "effectgate", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    ws = tmp_path / "repo"
    ws.mkdir()
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "test@effectgate.dev")
    _git(ws, "config", "user.name", "EffectGate Test")
    (ws / ".gitignore").write_text(".env\n*.db\n", encoding="utf-8")
    (ws / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8")
    (ws / "utils.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    _git(ws, "add", ".")
    _git(ws, "commit", "-qm", "init")
    return ws


def test_cross_process_hook_held_approve_rollback(git_repo: Path, tmp_path: Path) -> None:
    """Full subprocess loop: Hook rewrite -> CLI HELD -> CLI held/inspect -> approve -> rollback."""
    state = tmp_path / "state"
    app = git_repo / "app.py"
    uncommitted = "def greet():\n    # important uncommitted edits\n    return 'v2'\n"
    app.write_text(uncommitted, encoding="utf-8")

    # 1. Hook rewrites a destructive Bash command into an EffectGate CLI call.
    hook_out = process_pre_tool_use({
        "tool_name": "Bash",
        "cwd": str(git_repo),
        "tool_input": {"command": "git checkout -- app.py"},
    })
    rewritten = hook_out["hookSpecificOutput"]["updatedInput"]["command"]
    assert "effectgate --workspace" in rewritten
    assert shlex.split(rewritten)[-3:] == ["run", "--", "git checkout -- app.py"]

    # 2. Subprocess 1 runs the command -> HELD (exit code 2), file untouched on disk.
    r1 = _run_cli([
        "--workspace", str(git_repo),
        "--state-dir", str(state),
        "--backend", "shadow_snapshot",
        "run", "--json", "--", shlex.split(rewritten)[-1],
    ])
    assert r1.returncode == 2
    payload1 = json.loads(r1.stdout)
    tx_id = payload1["tx_id"]
    assert payload1["state"] == "HELD"
    assert app.read_text(encoding="utf-8") == uncommitted

    # 3. Subprocess 2 lists held transactions and inspects the persisted tx.
    r_held = _run_cli(["--workspace", str(git_repo), "--state-dir", str(state), "held"])
    assert r_held.returncode == 0
    held_items = json.loads(r_held.stdout)
    assert [h["tx_id"] for h in held_items] == [tx_id]

    r_insp = _run_cli(["--workspace", str(git_repo), "--state-dir", str(state), "inspect", tx_id])
    assert r_insp.returncode == 0
    insp = json.loads(r_insp.stdout)
    assert insp["held"]["tx_id"] == tx_id

    # 4. Subprocess 3 approves the persisted held transaction.
    r_app = _run_cli([
        "--workspace", str(git_repo),
        "--state-dir", str(state),
        "--backend", "shadow_snapshot",
        "approve", tx_id,
    ])
    assert r_app.returncode == 0
    assert json.loads(r_app.stdout)["approved"] is True
    assert "v1" in app.read_text(encoding="utf-8")

    # Held queue is now empty.
    r_held2 = _run_cli(["--workspace", str(git_repo), "--state-dir", str(state), "held"])
    assert json.loads(r_held2.stdout) == []

    # 5. Subprocess 4 rolls back the approved transaction via CAS Undo WAL.
    r_rb = _run_cli([
        "--workspace", str(git_repo),
        "--state-dir", str(state),
        "--backend", "shadow_snapshot",
        "rollback", tx_id,
    ])
    assert r_rb.returncode == 0
    assert json.loads(r_rb.stdout)["state"] == "ROLLED_BACK"
    assert app.read_text(encoding="utf-8") == uncommitted


def test_cross_process_held_aborts_on_external_edit(git_repo: Path, tmp_path: Path) -> None:
    """If the user edits a held file before approval, cross-process approve aborts safely."""
    state = tmp_path / "state"
    app = git_repo / "app.py"
    app.write_text("def greet():\n    # uncommitted v2\n    return 'v2'\n", encoding="utf-8")

    with EffectGate(git_repo, state_dir=state, backend="shadow_snapshot") as g1:
        res = g1.run("git checkout -- app.py")
        assert res.state == "HELD"
        tx_id = res.tx_id

    # External IDE saves newer work while tx is held.
    newer = "def greet():\n    # newer IDE save\n    return 'v3'\n"
    app.write_text(newer, encoding="utf-8")

    with EffectGate(git_repo, state_dir=state, backend="shadow_snapshot") as g2:
        out = g2.approve(tx_id)
        assert out["approved"] is False
        assert out["state"] == "DISCARDED"
        assert app.read_text(encoding="utf-8") == newer


def test_cross_process_commit_log_detects_overlap(git_repo: Path, tmp_path: Path) -> None:
    """Two separate EffectGate instances share commit_log.jsonl for conflict detection."""
    state = tmp_path / "state"
    with EffectGate(git_repo, state_dir=state, backend="shadow_snapshot") as g1:
        seq0 = g1.wal.current_commit_seq()
        r1 = g1.run("python -c \"open('shared.txt','w').write('from g1')\"")
        assert r1.state == "COMMITTED"

    with EffectGate(git_repo, state_dir=state, backend="shadow_snapshot") as g2:
        assert g2.wal.current_commit_seq() == seq0 + 1
        hits = g2.wal.overlapping_committed_paths([git_repo / "shared.txt"], seq0)
        assert len(hits) == 1


def test_deleted_dir_catches_mid_session_protected_db(git_repo: Path, tmp_path: Path) -> None:
    """Optimized sync_external_changes still catches mid-session protected files inside deleted dirs."""
    state = tmp_path / "state"
    with EffectGate(git_repo, state_dir=state, backend="shadow_snapshot") as g:
        assert g.run("echo ready").state == "COMMITTED"
        sub = git_repo / "data_sub"
        sub.mkdir()
        db = sub / "local.db"
        db.write_bytes(b"SQLite format 3\x00" + b"x" * 2048)
        r = g.run("python -c \"import shutil; shutil.rmtree('data_sub')\"")
        assert r.state == "HELD"
        assert "protected_asset_loss" in r.verdict.triggered_rules
        assert db.exists()


def test_mcp_tx_discard_tool(git_repo: Path, tmp_path: Path) -> None:
    state = tmp_path / "state"
    (git_repo / ".env").write_text("SECRET=abc\n", encoding="utf-8")
    with EffectGate(git_repo, state_dir=state, backend="shadow_snapshot") as gate:
        srv = EffectGateMCPServer(gate)
        r_exec = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "safe_exec", "arguments": {"command": "python -c \"import os; os.remove('.env')\""}},
        })
        assert r_exec is not None
        exec_data = json.loads(r_exec["result"]["content"][0]["text"])
        assert exec_data["state"] == "HELD"
        tx_id = exec_data["tx_id"]

        r_dis = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "tx_discard", "arguments": {"tx_id": tx_id}},
        })
        assert r_dis is not None
        dis_data = json.loads(r_dis["result"]["content"][0]["text"])
        assert dis_data["state"] == "DISCARDED"
        assert gate.list_held() == []


def test_install_and_uninstall_all_clients(tmp_path: Path) -> None:
    """Install/uninstall preserves existing user configs across JSON, TOML, and SKILL.md."""
    ws = tmp_path / "proj"
    ws.mkdir()

    # Pre-seed existing Claude Code settings & .mcp.json to verify non-destructive merge.
    (ws / ".claude").mkdir()
    (ws / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Read"]}, "hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "echo keep"}]}]}}),
        encoding="utf-8",
    )
    (ws / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"other": {"command": "other-mcp", "args": []}}}),
        encoding="utf-8",
    )

    # Dry-run writes nothing.
    dry = install_integration("claude-code", workspace=ws, scope="project", dry_run=True)
    assert all(c["action"] == "would_write" for c in dry["changes"])
    assert not (ws / ".claude" / "skills" / "effectgate" / "SKILL.md").exists()

    # Real install merges cleanly.
    res = install_integration("claude-code", workspace=ws, scope="project")
    assert all(c["action"] == "written" for c in res["changes"])
    settings = json.loads((ws / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert settings["permissions"] == {"allow": ["Read"]}
    assert len(settings["hooks"]["PreToolUse"]) == 2
    mcp = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))
    assert "other" in mcp["mcpServers"] and "effectgate" in mcp["mcpServers"]
    skill_path = ws / ".claude" / "skills" / "effectgate" / "SKILL.md"
    assert skill_path.read_text(encoding="utf-8") == EFFECTGATE_SKILL_MD

    # Doctor detects installed integrations.
    det = detect_integrations(ws)
    assert det["claude_code_project_hook"]["installed"] is True
    assert det["project_mcp_json"]["installed"] is True
    assert det["agent_skill_project"]["installed"] is True

    # Uninstall removes only EffectGate entries.
    uninstall_integration("claude-code", workspace=ws, scope="project")
    settings_after = json.loads((ws / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert len(settings_after["hooks"]["PreToolUse"]) == 1
    assert settings_after["hooks"]["PreToolUse"][0]["matcher"] == "Edit"
    mcp_after = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))
    assert "other" in mcp_after["mcpServers"] and "effectgate" not in mcp_after["mcpServers"]
    assert not skill_path.exists()

    # Claude Desktop (with custom dest), Cursor, Codex TOML, and standalone Skill.
    desktop_cfg = tmp_path / "claude_desktop_config.json"
    desktop_cfg.write_text(json.dumps({"mcpServers": {"keep": {"command": "x"}}}), encoding="utf-8")
    install_integration("claude-desktop", workspace=ws, dest=desktop_cfg)
    assert "effectgate" in json.loads(desktop_cfg.read_text(encoding="utf-8"))["mcpServers"]
    uninstall_integration("claude-desktop", workspace=ws, dest=desktop_cfg)
    assert "keep" in json.loads(desktop_cfg.read_text(encoding="utf-8"))["mcpServers"]
    assert "effectgate" not in json.loads(desktop_cfg.read_text(encoding="utf-8"))["mcpServers"]

    install_integration("cursor", workspace=ws, scope="project")
    assert (ws / ".cursor" / "mcp.json").is_file()
    uninstall_integration("cursor", workspace=ws, scope="project")
    assert "effectgate" not in json.loads((ws / ".cursor" / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]

    (ws / ".codex").mkdir()
    (ws / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
    install_integration("codex", workspace=ws, scope="project")
    toml_txt = (ws / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert 'model = "gpt-5"' in toml_txt and "[mcp_servers.effectgate]" in toml_txt
    uninstall_integration("codex", workspace=ws, scope="project")
    toml_after = (ws / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert 'model = "gpt-5"' in toml_after and "[mcp_servers.effectgate]" not in toml_after


def test_cli_doctor_and_skill_match_repo_skill(git_repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["--workspace", str(git_repo), "--state-dir", str(tmp_path / "st"), "doctor"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert "backends" in doc and "integrations" in doc and doc["pending_held"] == 0

    rc2 = cli_main(["skill"])
    assert rc2 == 0
    printed = capsys.readouterr().out
    repo_skill = Path(__file__).resolve().parents[1] / "skills" / "effectgate" / "SKILL.md"
    assert printed == repo_skill.read_text(encoding="utf-8")


@pytest.fixture
def linux_ws(tmp_path: Path) -> Path:
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux only")
    ok, reason = LinuxOverlayBackend().is_available(tmp_path / "scratch")
    if not ok:
        pytest.skip(reason)
    ws = tmp_path / "ws"
    ws.mkdir()
    return ws


@pytest.mark.linux_overlay
def test_linux_grants_wal_rollback_and_cross_process_held(linux_ws: Path, tmp_path: Path) -> None:
    """Linux overlayfs: granted dir writes are backed up by WAL & rolled back cleanly."""
    state = tmp_path / "state"
    grant = tmp_path / "grant"
    grant.mkdir()
    target = grant / "artifact.txt"
    target.write_text("v1\n", encoding="utf-8")

    with EffectGate(linux_ws, state_dir=state, backend="linux_overlay") as g:
        r = g.run("echo v2 > " + shlex.quote(str(target)), grants=[grant])
        assert r.state == "COMMITTED"
        assert r.rollback_available is True
        assert target.read_text(encoding="utf-8").strip() == "v2"

        rb = g.rollback(r.tx_id)
        assert rb["state"] == "ROLLED_BACK"
        assert target.read_text(encoding="utf-8") == "v1\n"


@pytest.mark.linux_overlay
def test_linux_cross_process_held_approve_and_conflict(linux_ws: Path, tmp_path: Path) -> None:
    """Linux overlayfs persisted HELD approves across processes, and aborts on lower-layer edit."""
    state = tmp_path / "state"
    env_file = linux_ws / ".env"
    env_file.write_text("TOKEN=keep\n", encoding="utf-8")

    # 1. Cross-process HELD -> approve -> rollback on Linux overlayfs.
    with EffectGate(linux_ws, state_dir=state, backend="linux_overlay") as g1:
        r1 = g1.run("rm .env")
        assert r1.state == "HELD"
        assert env_file.exists()
        tx1 = r1.tx_id

    with EffectGate(linux_ws, state_dir=state, backend="linux_overlay") as g2:
        app = g2.approve(tx1)
        assert app["approved"] is True
        assert not env_file.exists()
        rb = g2.rollback(tx1)
        assert rb["state"] == "ROLLED_BACK"
        assert env_file.read_text(encoding="utf-8") == "TOKEN=keep\n"

    # 2. Cross-process HELD -> external lower edit -> approve aborts cleanly.
    with EffectGate(linux_ws, state_dir=state, backend="linux_overlay") as g3:
        r2 = g3.run("rm .env")
        assert r2.state == "HELD"
        tx2 = r2.tx_id

    time.sleep(0.02)
    env_file.write_text("TOKEN=updated_by_ide\n", encoding="utf-8")

    with EffectGate(linux_ws, state_dir=state, backend="linux_overlay") as g4:
        app2 = g4.approve(tx2)
        assert app2["approved"] is False
        assert app2["state"] == "DISCARDED"
        assert env_file.read_text(encoding="utf-8") == "TOKEN=updated_by_ide\n"
