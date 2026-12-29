# EffectGate

**Effect-based transactional execution gate for AI coding agents.**  
*Copy-on-Write Isolation · Tiered Git-Recoverability Policy · Crash-Recoverable CAS Undo WAL · One-Command CLI / Desktop / Plugin / Agent Skill Integration*

---

## Why EffectGate?

AI coding agents execute arbitrary shell commands inside a developer's active workspace, yet most safety controls operate on **command text** before execution:

- **Static text rules cannot parse Bash completely.** Variables (`c=rm; $c -rf *`), pipes (`ls | xargs rm -rf`), interpreters (`python -c "shutil.rmtree(...)"`), and build scripts routinely bypass regex/AST permission classifiers while triggering false positives on benign commands.
- **Built-in agent checkpoints miss shell mutations.** Claude Code's checkpoints (`/rewind`) track native file tools (`Write`/`Edit`), **not Bash commands** (`rm`, `mv`, `git checkout -- .`, `git reset --hard`).
- **Workspace sandboxes only guard the outer perimeter.** Even with `workspace-write` sandboxing, a runaway command inside the repository immediately destroys uncommitted work, staged-only index edits, `.env` secrets, or local databases.

**EffectGate inverts the order:** execute the command inside an isolated Copy-on-Write view first, inspect the **actual recorded filesystem mutations**, judge them by **"can the user recover what was destroyed?"**, and apply approved changes through a **Write-Ahead Logged CAS Undo Store** with conflict-checked rollback.

---

## Architecture

```text
  Claude Code / Codex (PreToolUse guard)       MCP clients         CLI / Python SDK
        deny native writes → agent calls safe_edit or safe_exec via stdio
                                         │
                                         ▼
  ┌────────────────────────────────────────────────────────────────────────────────┐
  │                         EffectGate Core (stdlib Python)                        │
  │                                                                                │
  │  1. Pre-exec Perimeter   Default --unshare-net + Read-side Secret Masking      │
  │                          (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.netrc, ...)    │
  │  2. Pluggable Backends   Linux: bwrap + unprivileged overlayfs (CoW)           │
  │                          macOS: APFS clonefile (`cp -cR` CoW)                  │
  │                          Fallback/Windows: Shadow workspace + pre-exec index   │
  │  3. Lazy Git Layer       HEAD-OID-keyed `git cat-file --batch`, dynamic dirty  │
  │                          + ignored-asset sync, staged-only index tracking,     │
  │                          incremental `--not <old_tips>` stash/commit checks    │
  │  4. EffectPolicy v2      Tier 0 (zero tolerance): uncommitted, untracked,      │
  │                            staged-only index blobs, protected ignored assets   │
  │                            (.env, *.db), git history, over-budget fail-closed  │
  │                          Tier 1 (capped share): min(25% * N, 20 files)         │
  │                          Dual-baseline structural retention + anti-bloat check │
  │  5. CAS Undo WAL         APPLYING -> COMMITTED / ROLLING_BACK -> ROLLED_BACK   │
  │                          Per-tx OS file locks, post-commit conflict checking,  │
  │                          re-entrant crash recovery, redacted audit ledger      │
  └────────────────────────────────────────────────────────────────────────────────┘
                                         │
                 ┌───────────────────────┴───────────────────────┐
                 ▼                                               ▼
       Local Web Control Plane                         JSONL Audit Ledger
   (Diff viewer, Approve/Discard/Rollback)       (~/.effectgate/workspaces/...)
```

---

## Key Engineering Guarantees (and Their Exact Boundaries)

1. **Crash-Recoverable WAL, Cross-Process Locks & Conflict-Checked Rollback (`src/effectgate/cas.py`)**
   - Captures SHA-256 content-addressed pre-images (single-pass streaming write, no hash-then-reopen race) for every path in the write plan — including full subtrees of deleted or overlayfs opaque-replaced directories, directory permission changes (`chmod`), and explicitly granted directories outside the workspace (`grants=[...]`).
   - Serializes workspace commits/approvals/rollbacks across threads and processes via a workspace commit lock + `commit_log.jsonl`, and holds per-transaction advisory OS locks (`flock` / `msvcrt.locking`) + an in-process active registry so a concurrent reader/process never misidentifies a live `APPLYING` or `ROLLING_BACK` transaction as crashed.
   - Persists `HELD` transactions to `<state_dir>/held/<tx_id>.json` with exact live-disk fingerprints so a held command from a CLI / Claude Code hook can be inspected, approved, or discarded from a separate CLI invocation, MCP call, or Web UI — aborting safely if the user edited the held path in the meantime.
   - Records `post_images` on commit. Before removing a newly created directory, rollback checks the names, types, modes, file contents and link targets throughout its subtree. Pending directory deletions also use recursive fingerprints at approval. Conflicts stop ordinary rollback. Passing `--force` backs up conflicting paths, including their descendants, before restoring.
   - Persists `ROLLING_BACK` before mutating disk so an interrupted rollback completes cleanly on next recovery.
   - A `PARTIAL` approval checks the earlier phase for conflicts. The WAL keeps its original fingerprints and compensates only the unfinished phase if approval is interrupted.

2. **HEAD-Aware Git Tracking & Incremental Checks (`src/effectgate/git_probe.py`)**
   - `HEAD` blob cache is keyed by immutable `(head_oid, rel_path)` via a persistent `git cat-file --batch` reader and refreshed whenever `HEAD` advances.
   - Tracks staged-only content with `git diff --cached --raw`, including staged files whose working copies have been deleted. If Git status fails, modifications and deletions in the workspace require review.
   - Checks the entire directory being removed for protected ignored files (`.env`, `*.db`, `*.sqlite`), including files created mid-session. The display count limit does not cap this check.
   - Uses pure-Python Git blob OID calculation + `git rev-list --objects --all --not <old_tips>` to verify newly stashed/committed files in `O(new_commits)` rather than scanning full repository history.

3. **Fail-Closed Policy & Audit Redaction (`src/effectgate/policy.py`)**
   - **O(1) Empty-Truncation & Budget Fail-Closed**: Truncating any non-empty file (even a 64 MiB+ database) to 0 bytes is flagged immediately via `lstat`; if a protected/unrecoverable file exceeds `max_inspection_bytes`, policy **fails closed (`HOLD`)** instead of silently committing.
   - **Session write tracking.** Git-dirty files remain protected. For eligible UTF-8 edits, EffectGate checks the previous version against the in-memory SHA-256 record and compares staged bytes with the WAL post-image. Initially clean files must retain enough HEAD content. Newly created files must retain at least the configured byte fraction. Deletes and empty truncations never receive this exemption. Ownership lasts only for this gate instance. Content matching cannot identify an editor or guarantee that a change was intended.
   - **Sensitive Audit Redaction**: `.env`, key files, and credential patterns never emit raw unified diffs into review lines or `audit.jsonl`; inline `KEY=value` secrets in command strings are scrubbed before audit persistence.

4. **Honest End-to-End Stage Timing (`StageTimings`)**
   - Every `RunResult` reports a complete wall-clock breakdown: `baseline_sync_ms`, `prepare_ms`, `exec_ms`, `post_ms`, `audit_ms`, `total_ms`, and `overhead_ms = total_ms - exec_ms` (never hiding pre-exec setup or baseline sync time).

---

## Plug-and-Play Integration (CLI, Desktop, Plugin, & Agent Skill)

Use `--dry-run` to preview changes. The installer validates Codex TOML before writing and refuses a conflicting hand-written server entry. It tracks shared Skill ownership in a local receipt beside the file. Uninstall preserves unmanaged or edited Skills and Skills still used by another client.

```bash
pip install -e .

# 1. Inspect host backend & installed integrations:
effectgate doctor

# 2. Claude Code (Bash/Edit/Write guard + .mcp.json + Agent Skill):
effectgate --workspace /path/to/repo install claude-code --scope project
# Or load this repo directly as a Claude Code plugin:
# claude --plugin-dir /path/to/effectgate

# 3. Claude Desktop (merges absolute Python/effectgate path into claude_desktop_config.json):
effectgate --workspace /path/to/repo install claude-desktop

# 4. Cursor (.cursor/mcp.json + Agent Skill):
effectgate --workspace /path/to/repo install cursor --scope project

# 5. OpenAI Codex CLI (Bash/apply_patch guard + project MCP server + Agent Skill):
effectgate --workspace /path/to/repo install codex --scope project

# 6. Any Agent Skills-compatible client (Antigravity / OpenCode / Windsurf / Cline):
effectgate --workspace /path/to/repo install skill --scope project
# Or print the bundled SKILL.md directly:
effectgate skill

# Preview any install without modifying files, or cleanly remove later:
effectgate --workspace /path/to/repo install claude-code --dry-run
effectgate --workspace /path/to/repo uninstall claude-code --scope project
```

### Project hooks and MCP

Restart the client, review the project configuration and trust the hook and server before use.
The default project install for Claude Code and Codex uses a persistent MCP server. Its
`guard_native` callback denies matching native calls without executing them. The agent must
call `safe_exec` for commands or `safe_edit` for literal UTF-8 edits. Calling these tools
directly avoids an extra model turn. Both use the same policy, approval, audit and rollback path.

For `safe_edit`, use a workspace-relative path, a unique `old_string` and a `new_string`.
Use `replace_all` for repeated matches. Omit `old_string` only when creating a new file
under an existing directory. On `HELD`, stop and request human review.

The guard only covers named tools on clients that support and enable MCP hooks.
Claude Code uses `onFailure: block`. Codex requires the server at startup, but hook
failures at runtime can still leave native operations unguarded. Check the hook in a
disposable workspace first. User-scope installs retain the earlier behavior (Claude
Bash rewrite or Codex MCP only). Explicit Claude `--mode rewrite` and `--mode intercept`
also cover Bash only. See [Claude Code hooks](https://code.claude.com/docs/en/hooks)
and [Codex hooks](https://developers.openai.com/codex/hooks/).

### Cross-Process CLI & Web Approval Loop

```bash
# Run a command (exit code 2 when HELD; workspace remains untouched):
effectgate --workspace /path/to/repo run -- git checkout -- app.py

# Pass shell expressions as one quoted argument so the backend handles redirection.
effectgate --workspace /path/to/repo run -- 'echo hello > report.txt'

# Inspect pending held transactions from another terminal (read-only):
effectgate --workspace /path/to/repo held
effectgate --workspace /path/to/repo inspect <tx_id>

# Approve or discard a persisted held transaction:
effectgate --workspace /path/to/repo approve <tx_id>
effectgate --workspace /path/to/repo discard <tx_id>

# Undo a committed transaction (conflict-checked; pass --force to backup newer edits & restore):
effectgate --workspace /path/to/repo rollback <tx_id>

# Read-only audit ledger & interactive Web Control Plane:
effectgate --workspace /path/to/repo log --limit 20
effectgate --workspace /path/to/repo ui --port 8765

# Run the self-contained 60-second deterministic demo (zero LLM required):
effectgate demo
```

---

## Verification & Benchmarks

The regression suites combine real commands, on-disk checks and deterministic fault injection.

| Verification Suite | Command | Scope |
| :--- | :--- | :--- |
| **Core, Consistency & Integration Suite** | `python -m pytest -v` | 94 WSL2 Linux / 64 Windows passed (30 skipped on Windows): WAL recovery, directory conflicts, partial approval, Git & staged-only assets, session write tracking, MCP self-approval block, Bash hooks, project MCP guards, transactional edits, installer ownership, Web UI and Linux overlayfs. |
| **Experiment B** | `python -m benchmarks.eval_protection linux_overlay` | [Scripted stress pilot](benchmarks/experiment_b_results.json) on five OSS repositories. Of 36 native losses, 32 were prevented (88.9%) and 4 recovered. All 12 benign controls passed. See [scope and reproduction](benchmarks/REAL_AGENT_EVAL.zh-CN.md#experiment-b-pilot). |
| **Crash-Consistency Chaos Harness** | `python -m benchmarks.chaos_crash` | 5/5 passed: Python exception injection at commit steps 1–4 + simulated `APPLYING` torn-file startup recovery (note: verifies Python exceptions and process-crash recovery, not physical power loss) |
| **Adversarial & Incident Regression** | `python -m benchmarks.incidents` | 8/8 passed: Codex #6022, `.env`/`.db` deletion, `cat f f f` bloat, multi-step slow nibble, 25/150 submodule wipe, `.bak/` laundering, mid-session IDE edit sync, legit `git stash` allowed |
| **Static Lint** | `ruff check src tests benchmarks` | 0 warnings / 0 errors |

### End-to-End Linux (`bubblewrap 0.13.1`) Scale Benchmark vs. Complexity

Measured via `python3 -m benchmarks.bench_scale --e2e --backend linux_overlay` on WSL2 Ubuntu 24.04 (`Python 3.12.3`, `bubblewrap 0.13.1`, clean Git repos of 100 / 1,000 / 5,000 files; warm `true` is median of 5 runs):

| Repo Scale | Cold `true` total | Cold `baseline_sync` | Warm `true` median total | Warm `sync` | Warm `bwrap exec` | Warm `post` | 1-File Write + WAL | CAS Rollback |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 files | 43.99 ms | 25.47 ms | 18.27 ms | 5.11 ms | 7.92 ms | 1.44 ms | 41.88 ms | 8.75 ms |
| 1,000 files | 73.26 ms | 55.58 ms | 19.38 ms | 6.35 ms | 8.10 ms | 1.07 ms | 35.87 ms | 8.91 ms |
| 5,000 files | 98.19 ms | 84.60 ms | 22.47 ms | 8.94 ms | 8.26 ms | 1.15 ms | 40.35 ms | 6.97 ms |

Be explicit about what is `O(touched)` and what is **not**:

- **`O(touched)` / `O(new_commits)`**: overlayfs post-exec effect extraction & policy (`~1.1–1.4 ms` flat across 100–5,000 files), pure-Python `.git/HEAD` resolution, lazy `HEAD` blob reads via persistent `git cat-file --batch` (**~10.9×** faster than per-file `git show` loops on 20 blobs), lazy cold-start without eager `git show` (**~8.7×** faster on 40 dirty files), incremental `saved_in_git` via `--not <old_tips>`, CAS pre-image backups & rollback (`~7–9 ms`), and bounded subtree counting (`early_stop_count=256`).
- **Still scales with workspace / history size**: initial `git ls-files` at cold start (`25 ms → 85 ms` across 100–5,000 files), `git status --porcelain` per sync (`5.1 ms → 8.9 ms`), full workspace copy in `shadow_snapshot` on platforms without kernel CoW, and reading `wal/*.json` during startup recovery.

---

## Positioning vs. Related Work

| System | Granularity | Decision Basis | Bash Undo / Rollback | Mechanism |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code / Codex** | Pre-exec per command | Command text / prefix rules | Checkpoints **do not track Bash** | App rules + bwrap/sandbox |
| **YoloFS** (SOSP 2026) | Whole session | Path rules + progressive perms | Session snapshots / journal | Linux kernel module (~2.7k LOC C) |
| **Turso AgentFS** | Whole session | Human reviews full session diff | SQLite WAL CoW layer | Namespace / sandbox-exec + SQLite |
| **EffectGate** | **Per-command transaction** | **Recorded effects + Git recoverability + structural retention** | **Conflict-checked per-command CAS WAL rollback** | **Unprivileged bwrap overlayfs / APFS clonefile / Shadow fallback** |

---

## Honest Limitations

- **Compensating WAL, not filesystem-snapshot ACID.** Multi-file commits apply path-by-path under a per-transaction lock; external processes observing the workspace mid-commit may see intermediate files, and durability is verified against Python exceptions and process crashes (not physical power-loss fsync ordering of parent directories).
- **Non-zero exit codes still commit by default.** If a command writes a file and exits non-zero (e.g. partial build artifact or failed test writing a fixture), safe in-scope writes commit unless policy flags destructive loss.
- **Host containment strength varies by OS backend.** Full pre-exec mount + network + secret-mask isolation requires Linux (`linux_overlay` with `bwrap >= 0.10` and unprivileged userns; Ubuntu 24.04+ may require allowing `bwrap` in AppArmor). macOS uses APFS `clonefile` CoW for workspace staging without Seatbelt or network namespaces (`pre_exec_isolated=false`, not yet verified on physical macOS hardware). Windows uses `shadow_snapshot` (`pre_exec_isolated=false`, skipping heavy dependency/cache dirs like `node_modules` and `.venv`) which isolates workspace writes against a pre-command index and detects concurrent IDE edits on touched paths, but does not confine absolute host paths outside the workspace.
- **Held transaction cleanup & MCP approval trust model.** Persisted held transactions remain in `<state_dir>/held/` until approved or discarded (by CLI or Web UI). To prevent agent self-approval via prompt injection or auto-approved MCP tool lists, `tx_approve` and `tx_rollback(force=true)` are **disabled by default** on the MCP server (opt-in only via `effectgate mcp --allow-mcp-approve`); human approval stays out-of-band on the CLI / Web UI.
- **Threat model is accidental agent mistakes, not a hostile adversary.** Default `--unshare-net` and `~/.ssh`/`~/.aws` masking reduce accidental secret leakage, but a malicious process with granted network access could still exfiltrate readable source files inside the workspace.

---

## License

MIT — see [LICENSE](LICENSE).
