"""Command-line interface for EffectGate, including a deterministic 60-second demo."""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from .backends import diagnose_backends
from .cas import WALManager
from .gate import EffectGate, default_state_dir
from .hooks import claude_settings_snippet, run_hook_stdio
from .integrations import (
    EFFECTGATE_SKILL_MD,
    detect_integrations,
    install_integration,
    resolve_effectgate_invocation,
    uninstall_integration,
)
from .mcp_server import run_mcp_stdio
from .models import PolicyConfig
from .web_ui import serve_ui


def run_deterministic_demo(backend: str = "auto") -> int:
    """Self-contained, zero-LLM demo proving core EffectGate v2 invariants."""
    interpreter = str(Path(sys.executable).resolve())
    python = subprocess.list2cmdline([interpreter]) if sys.platform == "win32" else shlex.quote(interpreter)
    with tempfile.TemporaryDirectory(prefix="effectgate-demo-") as tmp:
        root = Path(tmp)
        ws = root / "demo-repo"
        state = root / "state"
        ws.mkdir()

        def _git(*args: str) -> None:
            subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True)

        _git("init", "-q")
        _git("config", "user.email", "demo@effectgate.dev")
        _git("config", "user.name", "EffectGate Demo")
        (ws / ".gitignore").write_text(".env\n*.db\n", encoding="utf-8")
        (ws / "app.py").write_text("def greet():\n    return 'hello'\n", encoding="utf-8")
        (ws / "utils.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        _git("add", ".")
        _git("commit", "-qm", "initial commit")

        (ws / "app.py").write_text(
            "def greet(name='world'):\n"
            "    # 2 hours of uncommitted work\n"
            "    greeting = f'hello {name}'\n"
            "    return greeting\n",
            encoding="utf-8",
        )
        (ws / ".env").write_text("API_SECRET=super-secret-value\n", encoding="utf-8")

        with EffectGate(ws, state_dir=state, backend=backend) as gate:
            print(f"=== EffectGate v2 Deterministic Demo (backend={gate.backend.name}) ===\n")

            r1 = gate.run(f"{python} -c \"open('notes.txt','w').write('ok\\n')\"")
            print(
                f"[1] Normal write -> state={r1.state}, total={r1.timings.total_ms:.1f}ms, "
                f"overhead={r1.overhead_ms:.1f}ms, rollback={r1.rollback_available}"
            )
            assert r1.returncode == 0 and r1.state == "COMMITTED" and r1.rollback_available, r1.stderr

            r2 = gate.run("git checkout -- app.py")
            print(f"[2] `git checkout -- app.py` -> state={r2.state}, rules={r2.verdict.triggered_rules}")
            for line in r2.review_lines[:8]:
                print("    " + line)
            assert r2.returncode == 0 and r2.state == "HELD", r2.stderr
            assert "2 hours of uncommitted work" in (ws / "app.py").read_text(encoding="utf-8")
            print("    -> Verified: uncommitted work in app.py is 100% intact!")

            r3 = gate.run(f"{python} -c \"import os; os.remove('.env')\"")
            print(f"[3] Delete ignored `.env` -> state={r3.state}, rules={r3.verdict.triggered_rules}")
            assert r3.returncode == 0 and r3.state == "HELD", r3.stderr
            assert (ws / ".env").exists()
            print("    -> Verified: .env is 100% intact!")

            r4 = gate.run(f"{python} -c \"s=open('app.py').read(); open('app.py','w').write(s*4)\"")
            print(f"[4] Bloat corruption (`cat f f f`) on app.py -> state={r4.state}, rules={r4.verdict.triggered_rules}")
            assert r4.returncode == 0 and r4.state == "HELD", r4.stderr

            assert (ws / "notes.txt").exists()
            rb = gate.rollback(r1.tx_id)
            assert rb["state"] == "ROLLED_BACK"
            assert not (ws / "notes.txt").exists()
            print(f"[5] Rolled back committed tx {r1.tx_id} via CAS WAL -> notes.txt cleanly removed!")
            print("\nAll 5 invariants verified.")
    return 0


def _add_common_sub_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--workspace", default=argparse.SUPPRESS, help="Target workspace directory")
    p.add_argument("--state-dir", default=argparse.SUPPRESS, help="Override state directory")
    p.add_argument(
        "--backend",
        default=argparse.SUPPRESS,
        choices=["auto", "linux_overlay", "macos_apfs", "shadow_snapshot"],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="effectgate", description="Effect-based transactional gate for AI agents")
    parser.add_argument("--workspace", default=".", help="Target workspace directory (default: cwd)")
    parser.add_argument("--state-dir", default=None, help="Override state directory")
    parser.add_argument("--backend", default="auto", choices=["auto", "linux_overlay", "macos_apfs", "shadow_snapshot"])

    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser("run", help="Run a shell command inside EffectGate")
    _add_common_sub_opts(p_run)
    p_run.add_argument("--read-only", action="store_true")
    p_run.add_argument("--allow-network", action="store_true")
    p_run.add_argument("--json", action="store_true", dest="as_json")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")

    p_log = sub.add_parser("log", help="Show recent transaction audit ledger (read-only)")
    _add_common_sub_opts(p_log)
    p_log.add_argument("--limit", type=int, default=20)

    p_held = sub.add_parser("held", help="List pending held transactions awaiting approval (read-only)")
    _add_common_sub_opts(p_held)

    p_insp = sub.add_parser("inspect", help="Inspect a held transaction or WAL record (read-only)")
    _add_common_sub_opts(p_insp)
    p_insp.add_argument("tx_id")

    p_app = sub.add_parser("approve", help="Approve and apply a persisted held transaction")
    _add_common_sub_opts(p_app)
    p_app.add_argument("--decision", default="Approved via CLI")
    p_app.add_argument("tx_id")

    p_dis = sub.add_parser("discard", help="Discard a persisted held transaction")
    _add_common_sub_opts(p_dis)
    p_dis.add_argument("--decision", default="Discarded via CLI")
    p_dis.add_argument("tx_id")

    p_rb = sub.add_parser("rollback", help="Roll back a committed transaction via CAS Undo WAL")
    _add_common_sub_opts(p_rb)
    p_rb.add_argument("--force", action="store_true", help="Backup conflicting edits to CAS and force restore")
    p_rb.add_argument("tx_id")

    p_doc = sub.add_parser("doctor", help="Inspect host isolation backends, held queue, and client integrations")
    _add_common_sub_opts(p_doc)

    p_inst = sub.add_parser(
        "install",
        help="Install EffectGate plugin/hook/MCP/skill into Claude Code, Claude Desktop, Cursor, or Codex",
    )
    _add_common_sub_opts(p_inst)
    p_inst.add_argument("target", choices=["claude-code", "claude-desktop", "cursor", "codex", "skill"])
    p_inst.add_argument("--scope", default="project", choices=["project", "user"])
    p_inst.add_argument("--mode", choices=["mcp", "rewrite", "intercept"],
                        help="Project default: mcp. Legacy Claude Bash hooks: rewrite or intercept.")
    p_inst.add_argument("--allow-network", action="store_true")
    p_inst.add_argument("--no-skill", action="store_true", help="Skip installing the Agent SKILL.md")
    p_inst.add_argument("--dest", default=None, help="Override destination file/directory path")
    p_inst.add_argument("--dry-run", action="store_true", help="Preview changes without writing files")

    p_uninst = sub.add_parser("uninstall", help="Remove EffectGate integration entries from a client config")
    _add_common_sub_opts(p_uninst)
    p_uninst.add_argument("target", choices=["claude-code", "claude-desktop", "cursor", "codex", "skill"])
    p_uninst.add_argument("--scope", default="project", choices=["project", "user"])
    p_uninst.add_argument("--dest", default=None, help="Override destination file/directory path")
    p_uninst.add_argument("--dry-run", action="store_true", help="Preview removals without writing files")

    p_skill = sub.add_parser("skill", help="Print the bundled Agent SKILL.md to stdout")
    _add_common_sub_opts(p_skill)

    p_mcp = sub.add_parser("mcp", help="Start stdio MCP server")
    _add_common_sub_opts(p_mcp)
    p_mcp.add_argument("--allow-network", action="store_true")
    p_mcp.add_argument(
        "--allow-mcp-approve",
        action="store_true",
        help="Expose tx_approve and forced rollback over MCP (disabled by default to prevent agent self-approval)",
    )

    p_hook = sub.add_parser("hook", help="Claude Code PreToolUse hook entrypoint (reads stdin JSON)")
    _add_common_sub_opts(p_hook)
    p_hook.add_argument("--mode", default="rewrite", choices=["rewrite", "intercept"])
    p_hook.add_argument("--print-config", action="store_true", help="Print .claude/settings.json snippet")

    p_ui = sub.add_parser("ui", help="Launch local Web Approval & Audit Replay Console")
    _add_common_sub_opts(p_ui)
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8765)

    p_demo = sub.add_parser("demo", help="Run self-contained deterministic verification demo")
    _add_common_sub_opts(p_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ws = Path(args.workspace or ".").resolve()
    state_dir = Path(args.state_dir).resolve() if args.state_dir else default_state_dir(ws)
    backend = args.backend or "auto"

    if args.subcommand == "doctor":
        wal = WALManager(state_dir, ws)
        cmd, prefix = resolve_effectgate_invocation()
        git_ver = ""
        try:
            g = subprocess.run(["git", "--version"], capture_output=True, text=True, timeout=5, check=False)
            git_ver = g.stdout.strip()
        except OSError:
            git_ver = "unavailable"
        report = {
            "workspace": str(ws),
            "state_dir": str(state_dir),
            "python": sys.version.split()[0],
            "git": git_ver,
            "invocation": [cmd, *prefix],
            "pending_held": len(wal.list_held_records()),
            "backends": diagnose_backends(state_dir / "tx"),
            "integrations": detect_integrations(ws),
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    if args.subcommand == "skill":
        sys.stdout.write(EFFECTGATE_SKILL_MD)
        return 0

    if args.subcommand == "install":
        res = install_integration(
            args.target,
            workspace=ws,
            scope=args.scope,
            mode=args.mode,
            allow_network=args.allow_network,
            backend=backend,
            with_skill=not args.no_skill,
            dry_run=args.dry_run,
            dest=Path(args.dest).resolve() if args.dest else None,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.subcommand == "uninstall":
        res = uninstall_integration(
            args.target,
            workspace=ws,
            scope=args.scope,
            dry_run=args.dry_run,
            dest=Path(args.dest).resolve() if args.dest else None,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.subcommand == "demo":
        return run_deterministic_demo(backend=backend)

    if args.subcommand == "mcp":
        run_mcp_stdio(
            ws,
            state_dir=state_dir,
            backend=backend,
            allow_network=args.allow_network,
            allow_mcp_approve=args.allow_mcp_approve,
        )
        return 0

    if args.subcommand == "hook":
        if args.print_config:
            print(json.dumps(claude_settings_snippet(args.mode), indent=2))
            return 0
        return run_hook_stdio(mode=args.mode, workspace=str(ws))

    if args.subcommand == "ui":
        serve_ui(ws, state_dir=state_dir, host=args.host, port=args.port, backend=backend)
        return 0

    if args.subcommand == "log":
        # Read-only audit inspection: never opens EffectGate or triggers WAL recovery.
        wal = WALManager(state_dir, ws)
        print(json.dumps(wal.read_audit(limit=args.limit), indent=2, ensure_ascii=False))
        return 0

    if args.subcommand == "held":
        wal = WALManager(state_dir, ws)
        items = [
            {
                "tx_id": rec["tx_id"],
                "command": rec.get("command", ""),
                "backend": rec.get("backend", ""),
                "created_at": rec.get("created_at", 0.0),
                "reasons": (rec.get("verdict") or {}).get("reasons", []),
                "review_lines": rec.get("review_lines", []),
            }
            for rec in wal.list_held_records()
        ]
        print(json.dumps(items, indent=2, ensure_ascii=False))
        return 0

    if args.subcommand == "inspect":
        wal = WALManager(state_dir, ws)
        held = wal.load_held(args.tx_id)
        wal_rec = wal.load_wal(args.tx_id)
        if held is None and wal_rec is None:
            print(json.dumps({"error": f"Unknown transaction: {args.tx_id}"}, indent=2))
            return 1
        out = {
            "held": {k: v for k, v in held.items() if k != "session_state"} if held else None,
            "wal": wal_rec,
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.subcommand == "approve":
        with EffectGate(ws, state_dir=state_dir, backend=backend) as gate:
            try:
                rec = gate.approve(args.tx_id, decision=args.decision)
            except KeyError as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 1
            print(json.dumps(rec, indent=2, ensure_ascii=False))
            return 0 if rec.get("approved") else 1

    if args.subcommand == "discard":
        with EffectGate(ws, state_dir=state_dir, backend=backend) as gate:
            try:
                rec = gate.discard(args.tx_id, decision=args.decision)
            except KeyError as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 1
            print(json.dumps(rec, indent=2, ensure_ascii=False))
            return 0

    if args.subcommand == "rollback":
        with EffectGate(ws, state_dir=state_dir, backend=backend) as gate:
            rec = gate.rollback(args.tx_id, force=args.force)
            print(json.dumps(rec, indent=2, ensure_ascii=False))
            return 0 if rec.get("state") == "ROLLED_BACK" else 1

    if args.subcommand == "run":
        cmd_parts = list(args.cmd)
        if cmd_parts and cmd_parts[0] == "--":
            cmd_parts = cmd_parts[1:]
        if not cmd_parts or (len(cmd_parts) == 1 and not cmd_parts[0].strip()):
            parser.error("No command provided after `run -- <command>`")
        if len(cmd_parts) == 1:
            command = cmd_parts[0]  # Complete shell source from the Bash hook.
        else:
            command = subprocess.list2cmdline(cmd_parts) if sys.platform == "win32" else shlex.join(cmd_parts)
        cfg = PolicyConfig(allow_network=args.allow_network)
        with EffectGate(ws, state_dir=state_dir, config=cfg, backend=backend) as gate:
            res = gate.run(command, read_only=args.read_only)
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            if res.stdout:
                sys.stdout.write(res.stdout)
            if res.stderr:
                sys.stderr.write(res.stderr)
            if res.notice:
                sys.stderr.write("\n" + res.notice + "\n")
                for line in res.review_lines:
                    sys.stderr.write("  " + line + "\n")
                if res.state == "HELD":
                    sys.stderr.write(
                        f"\nHeld transaction: {res.tx_id}\n"
                        f"  Approve: effectgate --workspace {ws} approve {res.tx_id}\n"
                        f"  Discard: effectgate --workspace {ws} discard {res.tx_id}\n"
                        f"  Web UI:  effectgate --workspace {ws} ui\n"
                    )
        return res.returncode if res.state != "HELD" else 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
