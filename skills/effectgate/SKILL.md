---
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
