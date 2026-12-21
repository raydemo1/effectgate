"""Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server.

Allows Claude Code, Cursor, Cline, LangGraph, or any MCP-compatible agent to
execute shell commands through EffectGate's transactional sandbox with zero
changes to the host agent.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TextIO

from .gate import EffectGate
from .models import PolicyConfig

PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS = [
    {
        "name": "safe_exec",
        "description": (
            "Execute a shell command inside EffectGate's transactional sandbox. "
            "Safe changes commit atomically with an instant rollback handle; "
            "destructive or out-of-scope changes are held with a diff for human review."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to run."},
                "cwd": {"type": "string", "description": "Optional working directory inside workspace."},
                "read_only": {"type": "boolean", "description": "Run in fast read-only mode.", "default": False},
                "timeout": {"type": "number", "description": "Timeout in seconds.", "default": 120},
            },
            "required": ["command"],
        },
    },
    {
        "name": "tx_list",
        "description": "List recent EffectGate transactions (committed, held, rolled back).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "tx_inspect",
        "description": "Inspect full diff, triggered policy rules, and metadata of a held or audited transaction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx_id": {"type": "string", "description": "Transaction ID to inspect."},
            },
            "required": ["tx_id"],
        },
    },
    {
        "name": "tx_approve",
        "description": "Apply a held transaction after explicit human confirmation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx_id": {"type": "string", "description": "Held transaction ID to apply."},
                "decision": {"type": "string", "default": "Approved via MCP"},
            },
            "required": ["tx_id"],
        },
    },
    {
        "name": "tx_discard",
        "description": "Discard a held transaction and clean up its staged files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx_id": {"type": "string", "description": "Held transaction ID to discard."},
                "decision": {"type": "string", "default": "Discarded via MCP"},
            },
            "required": ["tx_id"],
        },
    },
    {
        "name": "tx_rollback",
        "description": "Roll back a previously committed transaction via the CAS Undo WAL (conflict-checked by default).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx_id": {"type": "string", "description": "Committed transaction ID to revert."},
                "force": {"type": "boolean", "description": "Backup newer conflicting edits to CAS and force restore.", "default": False},
            },
            "required": ["tx_id"],
        },
    },
]


class EffectGateMCPServer:
    """Handles MCP JSON-RPC 2.0 requests against an EffectGate instance."""

    def __init__(self, gate: EffectGate) -> None:
        self.gate = gate

    def handle_request(self, request: dict) -> dict | None:
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "effectgate", "version": "0.2.0"},
                },
            )
        if method == "ping":
            return self._ok(req_id, {})
        if method == "tools/list":
            return self._ok(req_id, {"tools": TOOL_DEFINITIONS})
        if method == "tools/call":
            return self._call_tool(req_id, params.get("name", ""), params.get("arguments") or {})
        return self._err(req_id, -32601, f"Method not found: {method}")

    def _call_tool(self, req_id: object, name: str, args: dict) -> dict:
        try:
            if name == "safe_exec":
                res = self.gate.run(
                    command=str(args["command"]),
                    cwd=args.get("cwd"),
                    read_only=bool(args.get("read_only", False)),
                    timeout=float(args.get("timeout", 120.0)),
                )
                payload = res.to_dict()
            elif name == "tx_list":
                limit = int(args.get("limit", 20))
                payload = {
                    "held": self.gate.list_held(),
                    "audit": self.gate.wal.read_audit(limit=limit),
                }
            elif name == "tx_inspect":
                tx_id = str(args["tx_id"])
                held = self.gate.inspect_held(tx_id)
                wal = self.gate.wal.load_wal(tx_id)
                if held is None and wal is None:
                    return self._tool_text(req_id, {"error": f"Unknown transaction: {tx_id}"}, is_error=True)
                payload = {"held": held, "wal": wal}
            elif name == "tx_approve":
                payload = self.gate.approve(
                    str(args["tx_id"]),
                    decision=str(args.get("decision", "Approved via MCP")),
                )
            elif name == "tx_discard":
                payload = self.gate.discard(
                    str(args["tx_id"]),
                    decision=str(args.get("decision", "Discarded via MCP")),
                )
            elif name == "tx_rollback":
                payload = self.gate.rollback(str(args["tx_id"]), force=bool(args.get("force", False)))
            else:
                return self._err(req_id, -32602, f"Unknown tool: {name}")
            return self._tool_text(req_id, payload, is_error=False)
        except Exception as exc:
            return self._tool_text(req_id, {"error": str(exc)}, is_error=True)

    @staticmethod
    def _tool_text(req_id: object, payload: dict, *, is_error: bool) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                "isError": is_error,
            },
        }

    @staticmethod
    def _ok(req_id: object, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: object, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._err(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()
                continue
            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
                out_stream.flush()


def run_mcp_stdio(
    workspace: str | Path,
    *,
    state_dir: str | Path | None = None,
    backend: str = "auto",
    allow_network: bool = False,
) -> None:
    cfg = PolicyConfig(allow_network=allow_network)
    with EffectGate(workspace, state_dir=state_dir, config=cfg, backend=backend) as gate:
        EffectGateMCPServer(gate).serve_stdio()
