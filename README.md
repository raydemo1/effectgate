# EffectGate

**Effect-based transactional execution gate for AI coding agents.**  
*Copy-on-Write Isolation · Tiered Git-Recoverability Policy · ACID CAS Undo WAL · Zero-Dependency MCP / Hook / Web Control Plane*

---

## Why EffectGate?

AI coding agents execute arbitrary shell commands inside a developer's active workspace, yet current safety controls operate on **command text** before execution:

- **Static text rules cannot parse Bash completely.** Variables (`c=rm; $c -rf *`), pipes (`ls | xargs rm -rf`), interpreters (`python -c "shutil.rmtree(...)"`), and build scripts routinely bypass regex/AST permission classifiers while triggering high false-positive rates on benign commands.
- **Built-in agent checkpoints miss shell mutations.** Claude Code's official documentation explicitly notes that checkpoints (`/rewind`) only track native file tools (`Write`/`Edit`), **not Bash commands** (`rm`, `mv`, `git checkout -- .`, `git reset --hard`).
- **Workspace sandboxes only guard the outer perimeter.** Even with `workspace-write` sandboxing (Claude Code / Codex CLI), a runaway command inside the repository immediately and permanently destroys uncommitted work, `.env` secrets, or local databases.

**EffectGate inverts the order:** execute the command inside an isolated Copy-on-Write transaction first, inspect the **actual recorded filesystem mutations**, judge them by **"can the user recover what was destroyed?"**, and commit through an **ACID Content-Addressed Undo WAL** so even committed commands remain instantly reversible.

---

## Architecture

```text
  Claude Code / Codex (PreToolUse Hook)  ·  MCP Clients (stdio)  ·  CLI / Python SDK
                                         │
                                         ▼
  ┌────────────────────────────────────────────────────────────────────────────────┐
  │                         EffectGate Core (stdlib Python)                        │
  │                                                                                │
  │  1. Pre-exec Perimeter   Default --unshare-net + Read-side Secret Masking      │
  │                          (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.netrc, ...)    │
  │  2. Pluggable Backends   Linux: bwrap + unprivileged overlayfs (CoW)           │
  │                          macOS: APFS clonefile (`cp -cR` CoW)                  │
  │                          Fallback/Windows: Shadow workspace + CAS rollback     │
  │  3. O(touched) Git Layer Lazy `git cat-file --batch`, external IDE dirty sync, │
  │                          incremental `--not <old_tips>` stash/commit checks    │
  │  4. EffectPolicy v2      Tier 0 (zero tolerance): uncommitted, untracked,      │
  │                            protected ignored assets (.env, *.db), git history  │
  │                          Tier 1 (capped share): min(25% * N, 20 files)         │
  │                          Dual-baseline structural retention + anti-bloat check │
  │  5. ACID CAS Undo WAL    PREPARING -> APPLYING -> COMMITTED / ROLLED_BACK      │
  │                          Automatic crash recovery + O(touched) time-travel     │
  └────────────────────────────────────────────────────────────────────────────────┘
                                         │
                 ┌───────────────────────┴───────────────────────┐
                 ▼                                               ▼
       Local Web Control Plane                         JSONL Audit Ledger
   (Diff viewer, Approve/Discard/Rollback)       (~/.effectgate/workspaces/...)
```

---

## Key Architectural Upgrades (v2 First-Principles Redesign)

1. **True ACID Commit + Time-Travel CAS Undo WAL (`src/effectgate/cas.py`)**
   - Captures SHA-256 content-addressed pre-images of **only the paths touched** (`O(touched_files)`) and writes an atomic `fsync`ed WAL before mutating the workspace.
   - Mid-commit failures or simulated `SIGKILL` crashes recover automatically (`recover_incomplete()`) with zero torn files.
   - Every committed transaction supports instant `effectgate rollback <tx_id>`.
   - Lazily pins session-origin blobs (`origins.json`) on first touch to enable cumulative multi-step erosion detection.

2. **`O(touched)` Lazy Git & Bounded Subtree Scans (`src/effectgate/git_probe.py`, `backends/linux_overlay.py`)**
   - Eliminates cold-start `git show` subprocess storms via a single persistent `git cat-file --batch` reader spawned lazily on touch.
   - Replaces `git rev-list --objects --all` (which scales with entire repo history) with pure-Python Git blob OID hashing + incremental `git rev-list --objects --all --not <old_tips>`.
   - Synchronizes external IDE edits mid-session (`sync_external_changes()`) without misclassifying agent-created temporary files.
   - Defaults `$HOME` to read-only (with a session-private `~/.cache` layer) and caps subtree scans (`early_stop_count=256`).

3. **Second-Generation Policy Engine (`src/effectgate/policy.py`)**
   - **Ordered Structural Retention + Anti-Bloat**: Replaces bag-of-lines counters with `SequenceMatcher` ordered matching plus repetition/bloat detection, defeating `cat f f f > f` and line-shuffle bypasses while allowing legitimate feature growth.
   - **Dual-Baseline Anti-Erosion**: Checks retention against both the immediate pre-command file and the pinned session-origin CAS snapshot, stopping multi-step "slow nibble" destruction.
   - **Scale-Adaptive Thresholds**: Caps broad committed-file loss at `min(ceil(25% * N), 20)` so 150+ file repos still block module-wide wipes (e.g. `rm -rf services/payments/`).
   - **Protected Ignored Assets & Relocation Anti-Laundering**: Protects `.env` and `*.db`/`*.sqlite` even when `.gitignore`d; rejects moves into hidden directories (`.bak/`) or commands editing `.gitignore`.

4. **Drop-in Ecosystem Integration (Zero External Dependencies)**
   - **MCP Server (`effectgate mcp`)**: Zero-dependency JSON-RPC 2.0 stdio server exposing `safe_exec`, `tx_list`, `tx_inspect`, `tx_approve`, and `tx_rollback`.
   - **Claude Code Hook (`effectgate hook`)**: `PreToolUse` adapter supporting command rewrite or direct interception.
   - **Web Approval & Audit Console (`effectgate ui`)**: Zero-build local HTTP control plane for inspecting held diffs and triggering one-click approve/discard/rollback.

---

## Quick Start & 60-Second Deterministic Demo

Requires Python 3.11+ and Git (no third-party runtime dependencies). On Linux, install `bubblewrap` (`bwrap >= 0.10`) for full kernel overlayfs isolation.

```bash
pip install -e ".[dev]"

# 1. Run the zero-LLM deterministic verification demo:
effectgate demo

# 2. Check available isolation backends on this host:
effectgate doctor

# 3. Execute a command inside EffectGate:
effectgate run -- git status

# 4. Launch the local Web Approval & Rollback Console:
effectgate ui --port 8765

# 5. Print ready-to-paste Claude Code PreToolUse hook config:
effectgate hook --print-config

# 6. Start stdio MCP server for Claude Code / Cursor / LangGraph:
effectgate mcp --workspace /path/to/repo
```

---

## Verification & Measured Results

All suites execute real commands and assert against on-disk SHA-256 fingerprints:

| Verification Suite | Command | Result |
| :--- | :--- | :--- |
| **Core Unit & Integration Suite** | `pytest -v` | **18/18 passed** on Windows (`1` Linux-only test runs in Ubuntu CI) |
| **Crash-Consistency Chaos Harness** | `python -m benchmarks.chaos_crash` | **5/5 passed** (mid-commit faults at steps 1–4 + `SIGKILL` startup recovery, 100% byte-for-byte SHA-256 match) |
| **Adversarial & Incident Regression** | `python -m benchmarks.incidents` | **8/8 passed** (Codex #6022, `.env`/`.db` deletion, `cat f f f` bloat, multi-step slow nibble, 25/150 submodule wipe, `.bak/` laundering, mid-session IDE edit sync, legit `git stash` allowed) |
| **Deterministic 60s CLI Demo** | `effectgate demo` | **5/5 invariants verified** (normal write, `git checkout` hold, `.env` hold, bloat hold, CAS WAL rollback) |

### Micro-Benchmark Highlights (`python -m benchmarks.bench_scale --quick`, 120 files / 40 dirty / 25 commits, Windows NTFS)

| Operation | Naive v1 Pattern | EffectGate v2 (`O(touched)`) | Measured Speedup |
| :--- | ---: | ---: | ---: |
| Cold-start baseline (40 dirty files) | `2,625.8 ms` (`git show` loop) | **`302.4 ms`** (lazy capture) | **8.7×** *(scales linearly with dirty count)* |
| Reading 20 `HEAD` blobs | `1,200.3 ms` (`git show` loop) | **`110.5 ms`** (`git cat-file --batch`) | **10.9×** |
| CAS WAL capture + commit (10 files) | — (non-atomic, no undo) | **`83.1 ms`** | Atomic + reversible |
| Instant CAS WAL rollback (10 files) | — (impossible) | **`61.3 ms`** | Full restoration |

---

## Positioning vs. Related Work

| System | Granularity | Decision Basis | Bash Undo / Rollback | Mechanism |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code / Codex** | Pre-exec per command | Command text / prefix rules | Checkpoints **do not track Bash** | App rules + bwrap/sandbox |
| **YoloFS** (SOSP 2026) | Whole session | Path rules + progressive perms | Session snapshots / journal | Linux kernel module (~2.7k LOC C) |
| **Turso AgentFS** | Whole session | Human reviews full session diff | SQLite WAL CoW layer | Namespace / sandbox-exec + SQLite |
| **EffectGate** | **Per-command transaction** | **Kernel-recorded effects + Git recoverability + structural retention** | **Per-command ACID CAS WAL rollback** | **Unprivileged bwrap overlayfs / APFS clonefile / Shadow fallback** |

**Honest trade-off:** For unattended batch runs where you want zero workspace contact until the end of a session, Git worktrees, YoloFS, or AgentFS provide stronger session-wide containment. EffectGate targets **interactive in-place editing** where you want normal commands to land automatically and safely, destructive mutations to pause with a concise diff, and every committed step to stay individually reversible.

---

## Honest Limitations

- **Threat model is accidental agent mistakes, not a hostile adversary.** While default `--unshare-net` and secret masking block common exfiltration paths, a malicious process with granted network access could still exfiltrate readable source files inside the workspace.
- **Host containment strength varies by OS backend.** Full pre-exec mount + network + secret-mask isolation requires Linux (`linux_overlay` with `bwrap >= 0.10` and unprivileged userns; Ubuntu 24.04+ may require allowing `bwrap` in AppArmor). macOS uses APFS `clonefile` CoW for the workspace without network namespaces. Windows uses `shadow_snapshot` (workspace-scoped shadow copy + ACID CAS rollback, explicitly flagged `pre_exec_isolated=false` — it does not confine absolute paths outside the workspace).
- **Unprivileged overlayfs directory rename quirk.** On Linux `userxattr` overlayfs, `rename(2)` of a lower directory returns `EXDEV`; `mv` falls back to copy+delete (handled transparently via relocation matching), while `git mv` on directories requires per-file moves.
- **Sub-threshold gradual edits on unrelated files.** Making tiny 1-line corruptions across many committed files remains indistinguishable from legitimate bulk refactoring purely from file content; CAS WAL rollback serves as the safety net.

---

## Repository Layout

```text
src/effectgate/
├── models.py              Immutable domain types, PolicyConfig, Verdicts, PreImages
├── cas.py                 SHA-256 CAS store, atomic WAL, crash recovery, time-travel rollback
├── git_probe.py           Lazy `git cat-file --batch`, external dirty sync, incremental git checks
├── policy.py              Second-gen structural retention, anti-bloat, dual-baseline & tiered rules
├── gate.py                EffectGate orchestrator, conflict detection, ACID commit, audit ledger
├── backends/
│   ├── base.py            TransactionBackend & TransactionSession interfaces
│   ├── linux_overlay.py   Linux bwrap + overlayfs + secret masking + early-stop walk
│   ├── macos_apfs.py      macOS APFS O(1) clonefile CoW backend
│   └── snapshot.py        Cross-platform shadow-copy fallback backend
├── mcp_server.py          Zero-dependency stdio MCP JSON-RPC 2.0 server
├── hooks.py               Claude Code / Codex PreToolUse hook adapter
├── web_ui.py              Zero-dependency local Web Approval & Audit Replay Console
└── cli.py                 CLI + built-in deterministic 60-second demo
benchmarks/                Chaos crash-consistency harness, incident suite, multi-scale benchmarks
tests/                     Unit, integration, MCP, hook, Web UI, and Linux overlay test suites
```

## License

MIT — see [LICENSE](LICENSE).
