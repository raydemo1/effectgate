"""Plug-and-play installers, desktop/CLI config mergers, diagnostics, and Agent Skill for EffectGate.

Supports zero-friction integration with:
- Claude Code (PreToolUse Hook + .mcp.json + Agent Skill + .claude-plugin manifest)
- Claude Desktop (claude_desktop_config.json MCP server with absolute interpreter path)
- Cursor (.cursor/mcp.json + Agent Skill)
- OpenAI Codex CLI (config.toml MCP server + Agent Skill)
- Generic Agent Skills clients (Antigravity / OpenCode / Windsurf / Cline via SKILL.md)
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Literal

InstallTarget = Literal["claude-code", "claude-desktop", "cursor", "codex", "skill"]
InstallScope = Literal["project", "user"]

_TOML_BEGIN = "# BEGIN EFFECTGATE MCP"
_TOML_END = "# END EFFECTGATE MCP"

EFFECTGATE_SKILL_MD = """---
name: effectgate
description: Execute workspace shell commands through EffectGate's transactional Copy-on-Write sandbox with Git-recoverability gating, conflict-checked CAS Undo WAL rollback, and human-in-the-loop approval for destructive mutations. Use whenever running shell commands that modify files, Git state, databases, or environment configs, or when undoing an earlier command's filesystem effects.
---

# EffectGate Transactional Shell Execution

EffectGate wraps shell commands inside an isolated Copy-on-Write transaction, evaluates the **actual filesystem effects** against Git recoverability and structural retention rules, and commits approved writes through a crash-recoverable CAS Undo WAL.

## 1. How to Execute Commands Safely

- **When the `effectgate` MCP server is available**:
  - Call `safe_exec(command=...)` for shell commands and `safe_edit(file_path=..., old_string=..., new_string=...)` for literal edits. Omit old_string only to create a new file. Use workspace-relative paths.
  - The project guard rejects native Bash, Edit, Write and apply_patch before execution. If rejected, use the corresponding protected tool. A HELD result means stop and request human review.
  - Pass `read_only=true` for pure inspection commands (`ls`, `rg`, `git status`, `git diff`, `pytest` when no fixture writes are needed) for lowest overhead.
- **When using a CLI shell (or Claude Code with `PreToolUse` hook)**:
  - Only the legacy Claude `--mode rewrite` hook wraps Bash automatically with `effectgate --workspace <ws> run -- <cmd>`.
  - Otherwise invoke directly:
    ```bash
    effectgate --workspace . run -- <command>
    ```

## 2. Interpreting Transaction Outcomes

Every EffectGate execution returns a `tx_id` and a `state`:

- **`COMMITTED`**: Safe changes were applied to the workspace and backed up in the CAS Undo WAL (`rollback_available: true`).
  - Record the `tx_id` if the user might want to undo the step later.
- **`HELD` (or `PARTIAL`)**: EffectGate blocked destructive or out-of-scope mutations (such as destroying uncommitted edits, untracked files, staged-only index content, `.env` / `*.db` protected assets, Git history, or bloating/truncating files). **None of the held file changes were written to disk.**
  - **CRITICAL RULE**: **NEVER** try to work around or bypass a `HELD` verdict by running an alternate command (for example rewriting the file via `python -c`, `cat`, `rm`, or raw shell tools).
  - Instead, present the user with:
    1. The exact `tx_id` and triggered policy rule(s) / reason(s).
    2. The redacted review diff (`review_lines`).
    3. Clear options to resolve it:
       - Approve via CLI: `effectgate --workspace <ws> approve <tx_id>`
       - Discard via CLI: `effectgate --workspace <ws> discard <tx_id>`
       - Review visually in Web Console: `effectgate --workspace <ws> ui`
  - Only call `tx_approve(tx_id=...)` **after** the user explicitly confirms they want those held changes applied.
- **`CONFLICT`**: Either a concurrent edit modified a touched file while the command/hold was pending, or a post-commit user edit modified a file before rollback.
  - Report the exact conflicting file paths to the user.
  - Never pass `force=true` / `--force` on rollback without explicit user confirmation (forced rollback backs up the newer user version into CAS before restoring).

## 3. Inspection & Rollback Workflow

- **List pending approvals and recent audit log**:
  - MCP: `tx_list(limit=20)`
  - CLI: `effectgate --workspace . held` and `effectgate --workspace . log --limit 20`
- **Inspect full details & diff of a transaction**:
  - MCP: `tx_inspect(tx_id=...)`
  - CLI: `effectgate --workspace . inspect <tx_id>`
- **Undo a committed shell command cleanly**:
  - MCP: `tx_rollback(tx_id=...)`
  - CLI: `effectgate --workspace . rollback <tx_id>`
- **Discard a pending held transaction**:
  - MCP: `tx_discard(tx_id=...)`
  - CLI: `effectgate --workspace . discard <tx_id>`

## 4. Diagnostics & One-Command Setup

If EffectGate is not yet wired into the user's client, suggest:
- `effectgate doctor` — check active isolation backend (`linux_overlay` / `macos_apfs` / `shadow_snapshot`) and installed client configs.
- `effectgate install claude-code` — configure Claude Code `PreToolUse` hook, `.mcp.json`, and this Skill.
- `effectgate install claude-desktop` — register the MCP server in Claude Desktop.
- `effectgate install cursor` — configure `.cursor/mcp.json` and this Skill.
- `effectgate install codex` — configure Codex project hooks, MCP server and this Skill.
"""


def resolve_effectgate_invocation() -> tuple[str, list[str]]:
    """Return `(command, prefix_args)` that works even under stripped desktop GUI PATHs."""
    exe_name = "effectgate.exe" if sys.platform == "win32" else "effectgate"
    sibling = Path(sys.executable).resolve().parent / exe_name
    if sibling.is_file():
        return str(sibling), []
    found = shutil.which("effectgate")
    if found:
        return str(Path(found).resolve()), []
    return str(Path(sys.executable).resolve()), ["-m", "effectgate"]


def build_mcp_server_entry(
    workspace: Path,
    *,
    allow_network: bool = False,
    backend: str = "auto",
) -> dict:
    """Build a standard MCP stdio server entry usable by Claude, Cursor, and desktop clients."""
    cmd, prefix = resolve_effectgate_invocation()
    args = [*prefix, "--workspace", str(workspace.resolve())]
    if backend != "auto":
        args += ["--backend", backend]
    args.append("mcp")
    if allow_network:
        args.append("--allow-network")
    return {"command": cmd, "args": args}


def build_hook_command(mode: str = "rewrite") -> str:
    cmd, prefix = resolve_effectgate_invocation()
    parts = [cmd, *prefix, "hook", "--mode", mode]
    if sys.platform == "win32":
        return subprocess.list2cmdline(parts)
    import shlex

    return " ".join(shlex.quote(p) for p in parts)


def claude_desktop_config_path() -> Path:
    """Return the platform-standard Claude Desktop configuration path."""
    home = Path.home()
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else (home / "AppData" / "Roaming")
        return base / "Claude" / "claude_desktop_config.json"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (home / ".config")
    return base / "Claude" / "claude_desktop_config.json"


def _atomic_write_text(path: Path, text: str, *, backup: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if backup and path.exists():
        bak = path.with_suffix(path.suffix + ".bak")
        if not bak.exists():
            shutil.copy2(path, bak)
    fd, tmp_name = tempfile.mkstemp(prefix=".eg-cfg-", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _update_json_file(
    path: Path,
    mutator: Callable[[dict], dict],
    *,
    dry_run: bool = False,
) -> dict:
    if path.exists():
        raw = path.read_text(encoding="utf-8").strip()
        data = json.loads(raw) if raw else {}
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object in {path}")
    else:
        data = {}

    updated = mutator(json.loads(json.dumps(data)))
    changed = updated != data
    rendered = json.dumps(updated, indent=2, ensure_ascii=False) + "\n"
    if not dry_run and changed:
        _atomic_write_text(path, rendered, backup=True)
    return {
        "path": str(path),
        "action": ("would_write" if dry_run else "written") if changed else "unchanged",
        "changed": changed,
        "preview": updated if dry_run else None,
    }


def _own_hook(handler: object) -> bool:
    if not isinstance(handler, dict):
        return False
    if handler.get("type") == "mcp_tool":
        return handler.get("server") == "effectgate" and handler.get("tool") == "guard_native"
    command = str(handler.get("command", ""))
    return "effectgate" in command and " hook --mode " in command


def _is_effectgate_hook_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    hooks = entry.get("hooks")
    if not isinstance(hooks, list):
        return False
    return any(_own_hook(h) for h in hooks)


def _merge_claude_hook(data: dict, *, mode: str) -> dict:
    _remove_claude_hook(data)
    hooks_root = data.setdefault("hooks", {})
    if not isinstance(hooks_root, dict):
        hooks_root = {}
        data["hooks"] = hooks_root
    pre_list = hooks_root.setdefault("PreToolUse", [])
    if not isinstance(pre_list, list):
        pre_list = []
        hooks_root["PreToolUse"] = pre_list
    if mode == "mcp":
        pre_list.append({
            "matcher": "^(Bash|Edit|Write)$",
            "hooks": [{"type": "mcp_tool", "server": "effectgate", "tool": "guard_native",
                       "onFailure": "block"}],
        })
    else:
        pre_list.append({"matcher": "Bash", "hooks": [{"type": "command", "command": build_hook_command(mode)}]})
    return data


def _remove_claude_hook(data: dict) -> dict:
    hooks_root = data.get("hooks")
    if not isinstance(hooks_root, dict):
        return data
    pre_list = hooks_root.get("PreToolUse")
    if not isinstance(pre_list, list):
        return data
    for item in list(pre_list):
        if _is_effectgate_hook_entry(item):
            item["hooks"] = [h for h in item["hooks"] if not _own_hook(h)]
            if not item["hooks"]:
                pre_list.remove(item)
    if not hooks_root["PreToolUse"]:
        hooks_root.pop("PreToolUse", None)
    if not hooks_root:
        data.pop("hooks", None)
    return data


def _merge_mcp_server(data: dict, entry: dict) -> dict:
    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        servers = {}
        data["mcpServers"] = servers
    servers["effectgate"] = entry
    return data


def _remove_mcp_server(data: dict) -> dict:
    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        servers.pop("effectgate", None)
    return data


def _format_codex_toml_block(entry: dict, *, guard: bool) -> str:
    cmd = json.dumps(entry["command"])
    args = ", ".join(json.dumps(a) for a in entry["args"])
    hook = (
        'required = true\n'
        '[[hooks.PreToolUse]]\n'
        'matcher = "^(Bash|apply_patch)$"\n'
        '[[hooks.PreToolUse.hooks]]\n'
        'type = "mcp_tool"\nserver = "effectgate"\ntool = "guard_native"\n'
    ) if guard else ""
    return (
        f"{_TOML_BEGIN}\n"
        "[mcp_servers.effectgate]\n"
        f"command = {cmd}\n"
        f"args = [{args}]\n"
        f"{hook}"
        f"{_TOML_END}\n"
    )


def _update_codex_toml(path: Path, entry: dict | None, *, dry_run: bool = False, guard: bool = False) -> dict:
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    tomllib.loads(existing)
    marker_re = re.compile(
        "^" + re.escape(_TOML_BEGIN) + r"\n.*?^" + re.escape(_TOML_END) + r"$(?:\n)?",
        flags=re.DOTALL | re.MULTILINE,
    )
    cleaned = marker_re.sub("", existing)
    if entry is not None:
        servers = tomllib.loads(cleaned).get("mcp_servers", {})
        if not isinstance(servers, dict) or "effectgate" in servers:
            raise ValueError(f"Existing unmanaged MCP configuration in {path}; no changes written")
        block = _format_codex_toml_block(entry, guard=guard)
        sep = "" if (not cleaned or cleaned.endswith("\n\n")) else ("\n" if cleaned.endswith("\n") else "\n\n")
        new_text = cleaned + sep + block
    else:
        new_text = cleaned

    tomllib.loads(new_text)
    changed = new_text != existing
    if not dry_run and changed:
        _atomic_write_text(path, new_text, backup=True)
    return {
        "path": str(path),
        "action": ("would_write" if dry_run else "written") if changed else "unchanged",
        "changed": changed,
        "preview": new_text if dry_run else None,
    }


def _update_skill_file(dest_file: Path, owner: str, *, install: bool, dry_run: bool) -> dict:
    """Only manage files created here. Multiple project clients share one skill."""
    receipt = dest_file.with_name(f".{dest_file.name}.effectgate.json")
    result = {"path": str(dest_file), "action": "unchanged", "changed": False}
    if dest_file.is_symlink() or receipt.is_symlink():
        return {**result, "action": "preserved"}
    record = json.loads(receipt.read_text(encoding="utf-8")) if receipt.exists() else {}
    owners = set(record.get("owners", []))
    existing = dest_file.read_bytes() if dest_file.exists() else None
    if existing is not None and hashlib.sha256(existing).hexdigest() != record.get("sha256"):
        # Includes unmanaged existing files and local edits after installation.
        return {**result, "action": "preserved"}
    if install:
        if owner in owners and existing is not None:
            return result
        owners.add(owner)
        action = "would_write" if dry_run else "written"
    else:
        if owner not in owners:
            return result
        owners.remove(owner)
        action = "would_remove" if dry_run else "removed"
    if not dry_run:
        if owners:
            if install and existing is None:
                _atomic_write_text(dest_file, EFFECTGATE_SKILL_MD, backup=False)
                record["sha256"] = hashlib.sha256(dest_file.read_bytes()).hexdigest()
            record["owners"] = sorted(owners)
            _atomic_write_text(receipt, json.dumps(record), backup=False)
        else:
            dest_file.unlink(missing_ok=True)
            receipt.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                dest_file.parent.rmdir()
    return {"path": str(dest_file), "action": action, "changed": True}


def install_integration(
    target: InstallTarget,
    *,
    workspace: Path,
    scope: InstallScope = "project",
    mode: str | None = None,
    allow_network: bool = False,
    backend: str = "auto",
    with_skill: bool = True,
    dry_run: bool = False,
    dest: Path | None = None,
) -> dict:
    """Install EffectGate into a CLI or desktop coding agent with safe, idempotent merges."""
    ws = workspace.resolve()
    if mode in {"rewrite", "intercept"} and target != "claude-code":
        raise ValueError("Legacy Bash hook modes are only supported by Claude Code.")
    if mode == "mcp" and target not in {"claude-code", "codex"}:
        raise ValueError("The MCP guard requires Claude Code or Codex.")
    if mode == "mcp" and scope != "project":
        raise ValueError("The MCP guard must be bound to one project. Use --scope project.")
    mode = mode or ("mcp" if scope == "project" else "rewrite")
    home = Path.home()
    mcp_entry = build_mcp_server_entry(ws, allow_network=allow_network, backend=backend)
    changes: list[dict] = []

    if target == "claude-code":
        settings_path = (ws / ".claude" / "settings.json") if scope == "project" else (home / ".claude" / "settings.json")
        changes.append(
            _update_json_file(settings_path, lambda d: _merge_claude_hook(d, mode=mode), dry_run=dry_run)
        )
        if scope == "project":
            changes.append(
                _update_json_file(ws / ".mcp.json", lambda d: _merge_mcp_server(d, mcp_entry), dry_run=dry_run)
            )
        if with_skill:
            skill_path = (
                (ws / ".claude" / "skills" / "effectgate" / "SKILL.md")
                if scope == "project"
                else (home / ".claude" / "skills" / "effectgate" / "SKILL.md")
            )
            changes.append(_update_skill_file(skill_path, target, install=True, dry_run=dry_run))
    elif target == "claude-desktop":
        cfg_path = dest if dest is not None else claude_desktop_config_path()
        changes.append(
            _update_json_file(cfg_path, lambda d: _merge_mcp_server(d, mcp_entry), dry_run=dry_run)
        )
    elif target == "cursor":
        mcp_path = (ws / ".cursor" / "mcp.json") if scope == "project" else (home / ".cursor" / "mcp.json")
        changes.append(
            _update_json_file(mcp_path, lambda d: _merge_mcp_server(d, mcp_entry), dry_run=dry_run)
        )
        if with_skill:
            skill_path = (
                (ws / ".agents" / "skills" / "effectgate" / "SKILL.md")
                if scope == "project"
                else (home / ".agents" / "skills" / "effectgate" / "SKILL.md")
            )
            changes.append(_update_skill_file(skill_path, target, install=True, dry_run=dry_run))
    elif target == "codex":
        toml_path = (ws / ".codex" / "config.toml") if scope == "project" else (home / ".codex" / "config.toml")
        changes.append(_update_codex_toml(toml_path, mcp_entry, dry_run=dry_run, guard=mode == "mcp"))
        if with_skill:
            skill_path = (
                (ws / ".agents" / "skills" / "effectgate" / "SKILL.md")
                if scope == "project"
                else (home / ".codex" / "skills" / "effectgate" / "SKILL.md")
            )
            changes.append(_update_skill_file(skill_path, target, install=True, dry_run=dry_run))
    elif target == "skill":
        if dest is not None:
            skill_path = dest / "SKILL.md" if dest.is_dir() or dest.suffix.lower() != ".md" else dest
        elif scope == "project":
            skill_path = ws / ".agents" / "skills" / "effectgate" / "SKILL.md"
        else:
            skill_path = home / ".agents" / "skills" / "effectgate" / "SKILL.md"
        changes.append(_update_skill_file(skill_path, target, install=True, dry_run=dry_run))
    else:
        raise ValueError(f"Unsupported install target: {target}")

    return {
        "target": target,
        "scope": scope,
        "workspace": str(ws),
        "dry_run": dry_run,
        "changes": changes,
    }


def uninstall_integration(
    target: InstallTarget,
    *,
    workspace: Path,
    scope: InstallScope = "project",
    dry_run: bool = False,
    dest: Path | None = None,
) -> dict:
    """Remove EffectGate entries from a client config without touching unrelated settings."""
    ws = workspace.resolve()
    home = Path.home()
    changes: list[dict] = []

    if target == "claude-code":
        settings_path = (ws / ".claude" / "settings.json") if scope == "project" else (home / ".claude" / "settings.json")
        if settings_path.exists():
            changes.append(_update_json_file(settings_path, _remove_claude_hook, dry_run=dry_run))
        if scope == "project" and (ws / ".mcp.json").exists():
            changes.append(_update_json_file(ws / ".mcp.json", _remove_mcp_server, dry_run=dry_run))
        skill_path = (
            (ws / ".claude" / "skills" / "effectgate" / "SKILL.md")
            if scope == "project"
            else (home / ".claude" / "skills" / "effectgate" / "SKILL.md")
        )
        changes.append(_update_skill_file(skill_path, target, install=False, dry_run=dry_run))
    elif target == "claude-desktop":
        cfg_path = dest if dest is not None else claude_desktop_config_path()
        if cfg_path.exists():
            changes.append(_update_json_file(cfg_path, _remove_mcp_server, dry_run=dry_run))
    elif target == "cursor":
        mcp_path = (ws / ".cursor" / "mcp.json") if scope == "project" else (home / ".cursor" / "mcp.json")
        if mcp_path.exists():
            changes.append(_update_json_file(mcp_path, _remove_mcp_server, dry_run=dry_run))
        skill_path = (
            (ws / ".agents" / "skills" / "effectgate" / "SKILL.md")
            if scope == "project"
            else (home / ".agents" / "skills" / "effectgate" / "SKILL.md")
        )
        changes.append(_update_skill_file(skill_path, target, install=False, dry_run=dry_run))
    elif target == "codex":
        toml_path = (ws / ".codex" / "config.toml") if scope == "project" else (home / ".codex" / "config.toml")
        if toml_path.exists():
            changes.append(_update_codex_toml(toml_path, None, dry_run=dry_run))
        skill_path = (
            (ws / ".agents" / "skills" / "effectgate" / "SKILL.md")
            if scope == "project"
            else (home / ".codex" / "skills" / "effectgate" / "SKILL.md")
        )
        changes.append(_update_skill_file(skill_path, target, install=False, dry_run=dry_run))
    elif target == "skill":
        if dest is not None:
            skill_path = dest / "SKILL.md" if dest.is_dir() or dest.suffix.lower() != ".md" else dest
        elif scope == "project":
            skill_path = ws / ".agents" / "skills" / "effectgate" / "SKILL.md"
        else:
            skill_path = home / ".agents" / "skills" / "effectgate" / "SKILL.md"
        changes.append(_update_skill_file(skill_path, target, install=False, dry_run=dry_run))
    else:
        raise ValueError(f"Unsupported uninstall target: {target}")

    return {
        "target": target,
        "scope": scope,
        "workspace": str(ws),
        "dry_run": dry_run,
        "changes": changes,
    }


def detect_integrations(workspace: Path) -> dict[str, dict]:
    """Inspect whether EffectGate is currently configured in common CLI/desktop clients."""
    ws = workspace.resolve()
    home = Path.home()

    def _json_has_mcp(path: Path) -> bool:
        if not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return isinstance(data, dict) and "effectgate" in (data.get("mcpServers") or {})
        except (OSError, json.JSONDecodeError):
            return False

    def _json_has_hook(path: Path) -> bool:
        if not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            hooks = (data.get("hooks") or {}).get("PreToolUse") or []
            return any(_is_effectgate_hook_entry(item) for item in hooks)
        except (OSError, json.JSONDecodeError):
            return False

    def _toml_has_mcp(path: Path) -> bool:
        if not path.is_file():
            return False
        try:
            return "[mcp_servers.effectgate]" in path.read_text(encoding="utf-8")
        except OSError:
            return False

    desktop_cfg = claude_desktop_config_path()
    return {
        "claude_code_project_hook": {
            "path": str(ws / ".claude" / "settings.json"),
            "installed": _json_has_hook(ws / ".claude" / "settings.json"),
        },
        "claude_code_user_hook": {
            "path": str(home / ".claude" / "settings.json"),
            "installed": _json_has_hook(home / ".claude" / "settings.json"),
        },
        "project_mcp_json": {
            "path": str(ws / ".mcp.json"),
            "installed": _json_has_mcp(ws / ".mcp.json"),
        },
        "claude_desktop_mcp": {
            "path": str(desktop_cfg),
            "installed": _json_has_mcp(desktop_cfg),
        },
        "cursor_project_mcp": {
            "path": str(ws / ".cursor" / "mcp.json"),
            "installed": _json_has_mcp(ws / ".cursor" / "mcp.json"),
        },
        "codex_user_mcp": {
            "path": str(home / ".codex" / "config.toml"),
            "installed": _toml_has_mcp(home / ".codex" / "config.toml"),
        },
        "agent_skill_project": {
            "path": str(ws / ".agents" / "skills" / "effectgate" / "SKILL.md"),
            "installed": (ws / ".agents" / "skills" / "effectgate" / "SKILL.md").is_file()
            or (ws / ".claude" / "skills" / "effectgate" / "SKILL.md").is_file(),
        },
    }
