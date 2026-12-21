"""Claude Code & Codex PreToolUse Hook adapter.

Bridges existing coding agents to EffectGate without modifying the host agent:
- `rewrite` mode: transforms Bash tool calls into
  `effectgate --workspace <ws> run -- <cmd>` via `updatedInput`.
- `intercept` mode: runs the command directly through EffectGate and denies the
  raw host bash invocation with the exact effect outcome & diff.
"""
from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Literal

from .gate import EffectGate
from .models import PolicyConfig


def process_pre_tool_use(
    payload: dict,
    *,
    mode: Literal["rewrite", "intercept"] = "rewrite",
    workspace: str | Path | None = None,
    backend: str = "auto",
) -> dict:
    """Process a Claude Code `PreToolUse` JSON hook event."""
    tool_name = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input") or {}
    if tool_name.lower() not in {"bash", "shell", "run_command"}:
        return {"continue": True}

    command = str(tool_input.get("command", ""))
    if not command.strip():
        return {"continue": True}

    # Do not rewrap simple EffectGate invocations. Compound Bash commands
    # must still be passed as a whole to the transactional shell.
    if not any(ch in command for ch in "\n;&|<>`$()"):
        if command.startswith(("effectgate ", "python -m effectgate ", "python3 -m effectgate ")):
            return {"continue": True}

    ws = Path(workspace or payload.get("cwd") or Path.cwd()).resolve()

    if mode == "rewrite":
        # Bash must deliver one literal command argument, including redirects,
        # pipes and quoting. Only the backend shell should interpret its syntax.
        wrapped = shlex.join(["effectgate", "--workspace", str(ws), "run", "--", command])
        updated = dict(tool_input)
        updated["command"] = wrapped
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": updated,
            }
        }

    with EffectGate(ws, config=PolicyConfig(), backend=backend) as gate:
        res = gate.run(command)
    if res.verdict.action == "hold":
        summary = "\n".join(res.review_lines)
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"[EffectGate HELD {res.tx_id}] {'; '.join(res.verdict.reasons)}\n{summary}"
                ),
            }
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"[EffectGate EXECUTED & COMMITTED {res.tx_id}] rc={res.returncode}\n"
                f"{res.stdout}{res.stderr}"
            ),
        }
    }


def claude_settings_snippet(mode: str = "rewrite") -> dict:
    """Return a ready-to-paste `.claude/settings.json` hook configuration."""
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"effectgate hook --mode {mode}",
                        }
                    ],
                }
            ]
        }
    }


def run_hook_stdio(mode: Literal["rewrite", "intercept"] = "rewrite", workspace: str | None = None) -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    payload = json.loads(raw)
    output = process_pre_tool_use(payload, mode=mode, workspace=workspace)
    sys.stdout.write(json.dumps(output, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0
