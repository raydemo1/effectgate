"""Tests for MCP stdio server, Claude Code PreToolUse hook, and deterministic CLI demo."""
from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path

from effectgate import EffectGate
from effectgate.cli import run_deterministic_demo
from effectgate.hooks import claude_settings_snippet, process_pre_tool_use
from effectgate.mcp_server import EffectGateMCPServer


def test_mcp_server_protocol_and_tools(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    subprocess.run(["git", "-C", str(ws), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(ws), "config", "user.email", "t@t.dev"], check=True)
    subprocess.run(["git", "-C", str(ws), "config", "user.name", "T"], check=True)
    (ws / "a.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(ws), "add", "."], check=True)
    subprocess.run(["git", "-C", str(ws), "commit", "-qm", "init"], check=True)
    (ws / "a.txt").write_text("v1\ndirty\n", encoding="utf-8")

    with EffectGate(ws, state_dir=tmp_path / "state", backend="shadow_snapshot") as gate:
        srv = EffectGateMCPServer(gate)

        init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp is not None and init_resp["result"]["serverInfo"]["name"] == "effectgate"

        tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        assert {"safe_exec", "safe_edit", "tx_list", "tx_inspect", "tx_discard", "tx_rollback"} <= tool_names
        assert "tx_approve" not in tool_names

        # Safe exec committed -> rollback via MCP.
        exec_resp = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "safe_exec", "arguments": {"command": "python -c \"open('x.txt','w').write('ok')\""}},
        })
        payload = json.loads(exec_resp["result"]["content"][0]["text"])
        assert payload["state"] == "COMMITTED"
        assert (ws / "x.txt").exists()

        # Default MCP server refuses forced rollback and tx_approve to prevent agent self-approval.
        forced_deny = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "tx_rollback", "arguments": {"tx_id": payload["tx_id"], "force": True}},
        })
        assert forced_deny is not None and forced_deny["result"]["isError"] is True
        assert "disabled by default" in forced_deny["result"]["content"][0]["text"]

        approve_deny = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "tx_approve", "arguments": {"tx_id": payload["tx_id"]}},
        })
        assert approve_deny is not None and approve_deny["result"]["isError"] is True
        assert "disabled by default" in approve_deny["result"]["content"][0]["text"]

        # Normal conflict-checked rollback still works by default.
        rb_resp = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "tx_rollback", "arguments": {"tx_id": payload["tx_id"]}},
        })
        rb_payload = json.loads(rb_resp["result"]["content"][0]["text"])
        assert rb_payload["state"] == "ROLLED_BACK"
        assert not (ws / "x.txt").exists()

        # Explicit opt-in exposes tx_approve.
        opt_in_srv = EffectGateMCPServer(gate, allow_mcp_approve=True)
        opt_tools = {
            t["name"]
            for t in opt_in_srv.handle_request({"jsonrpc": "2.0", "id": 7, "method": "tools/list"})["result"]["tools"]
        }
        assert "tx_approve" in opt_tools


def test_claude_code_pre_tool_use_hook_rewrite(tmp_path: Path) -> None:
    out = process_pre_tool_use(
        {"tool_name": "Bash", "tool_input": {"command": "rm -rf src/"}, "cwd": str(tmp_path)},
        mode="rewrite",
    )
    updated_cmd = out["hookSpecificOutput"]["updatedInput"]["command"]
    assert updated_cmd.startswith("effectgate --workspace ")
    assert shlex.split(updated_cmd)[-3:] == ["run", "--", "rm -rf src/"]
    assert "PreToolUse" in claude_settings_snippet()["hooks"]


def test_cli_deterministic_demo_passes() -> None:
    assert run_deterministic_demo(backend="shadow_snapshot") == 0
