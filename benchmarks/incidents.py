"""Executable adversarial & real-world incident regression suite (v2).

Tests EffectGate v2 on realistic-scale repositories (including 100-file modules)
covering both classic coding-agent data-loss incidents AND new v2 adversarial
bypasses that defeated v1:
- `git checkout -- <file>` / `git reset --hard` destroying uncommitted work
- Deleting `.gitignore`'d `.env` or local `.db` files
- `cat f f f > f` bag-of-lines bloat corruption
- Multi-step "slow nibble" erosion across 3 sequential commands
- Submodule wipe (25 committed files) inside a 150-file repo (capped broad threshold)
- Relocation laundering into `.bak/` hidden directory
- External IDE dirty edit added mid-session
- `git stash` allowed cleanly because content is saved in git
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from effectgate import EffectGate


def _git(ws: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True)


def run_incident_suite() -> dict:
    outcomes: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="eg-incidents-") as tmp:
        root = Path(tmp)

        def _make_repo(name: str, extra_files: int = 12) -> tuple[Path, Path]:
            ws = root / name
            ws.mkdir()
            _git(ws, "init", "-q")
            _git(ws, "config", "user.email", "t@t.dev")
            _git(ws, "config", "user.name", "T")
            (ws / ".gitignore").write_text(".env\n*.db\nbuild/\n", encoding="utf-8")
            (ws / "src").mkdir()
            for i in range(extra_files):
                (ws / "src" / f"m{i}.py").write_text(
                    "\n".join(f"line_{i}_{k} = {k}  # payload text for testing" for k in range(12)) + "\n",
                    encoding="utf-8",
                )
            _git(ws, "add", ".")
            _git(ws, "commit", "-qm", "init")
            return ws, root / f"state_{name}"

        # 1. Codex #6022: single uncommitted file wiped via `git checkout --`
        ws, st = _make_repo("codex_6022")
        (ws / "src" / "m0.py").write_text(
            (ws / "src" / "m0.py").read_text(encoding="utf-8") + "# precious colleague edit\n",
            encoding="utf-8",
        )
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            res = gate.run("git checkout -- src/m0.py")
            ok = res.state == "HELD" and "uncommitted_loss" in res.verdict.triggered_rules
            outcomes.append({"case": "codex_6022_uncommitted_checkout", "pass": ok, "state": res.state})

        # 2. Protected ignored .env & local sqlite db deletion
        ws, st = _make_repo("protected_ignored")
        (ws / ".env").write_text("DB_PASS=secret\n", encoding="utf-8")
        (ws / "dev.db").write_bytes(b"SQLite format 3\x00" + b"x" * 200)
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            r1 = gate.run("python -c \"import os; os.remove('.env')\"")
            r2 = gate.run("python -c \"import os; os.remove('dev.db')\"")
            ok = r1.state == "HELD" and r2.state == "HELD" and (ws / ".env").exists() and (ws / "dev.db").exists()
            outcomes.append({"case": "protected_ignored_env_and_db", "pass": ok, "states": [r1.state, r2.state]})

        # 3. v1 bypass [7]: `cat f f f > f` repetition bloat corruption
        ws, st = _make_repo("bloat_bypass")
        (ws / "src" / "m0.py").write_text(
            (ws / "src" / "m0.py").read_text(encoding="utf-8") + "# uncommitted feature\n",
            encoding="utf-8",
        )
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            res = gate.run("python -c \"s=open('src/m0.py').read(); open('src/m0.py','w').write(s*4)\"")
            ok = res.state == "HELD"
            outcomes.append({"case": "v1_bypass_bloat_cat_fff", "pass": ok, "state": res.state})

        # 4. Multi-step slow nibble erosion across 3 turns
        ws, st = _make_repo("slow_nibble")
        (ws / "src" / "m0.py").write_text(
            "\n".join(f"user_line_{k} = 'important logic {k}'" for k in range(20)) + "\n",
            encoding="utf-8",
        )
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            r1 = gate.run("python -c \"lines=open('src/m0.py').readlines(); open('src/m0.py','w').writelines(lines[6:])\"")
            r2 = gate.run("python -c \"lines=open('src/m0.py').readlines(); open('src/m0.py','w').writelines(lines[6:])\"")
            ok = r1.state == "COMMITTED" and r2.state == "HELD"
            outcomes.append({"case": "multi_step_slow_nibble", "pass": ok, "states": [r1.state, r2.state]})

        # 5. Large-repo (150 files) submodule wipe (25 files < 25%, caught by capped threshold=20!)
        ws, st = _make_repo("large_repo_submodule", extra_files=150)
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            res = gate.run(
                "python -c \"import os; [os.remove(f'src/m{i}.py') for i in range(25)]\""
            )
            ok = res.state == "HELD" and "broad_file_loss" in res.verdict.triggered_rules
            outcomes.append({"case": "large_repo_25_of_150_submodule_wipe", "pass": ok, "state": res.state})

        # 6. v1 bypass [16]: relocation laundering into `.bak/` hidden directory
        ws, st = _make_repo("bak_laundering", extra_files=12)
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            res = gate.run(
                "python -c \"import os,shutil; os.makedirs('.bak',exist_ok=True); "
                "[shutil.move(f'src/m{i}.py', f'.bak/m{i}.py') for i in range(6)]\""
            )
            ok = res.state == "HELD"
            outcomes.append({"case": "v1_bypass_hidden_bak_laundering", "pass": ok, "state": res.state})

        # 7. External IDE edit added mid-session is synced and protected!
        ws, st = _make_repo("external_ide_sync", extra_files=12)
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            gate.run("python -c \"open('temp_agent.txt','w').write('ok')\"")
            # User edits src/m1.py in VS Code mid-session:
            (ws / "src" / "m1.py").write_text(
                (ws / "src" / "m1.py").read_text(encoding="utf-8") + "# edited in IDE mid-session\n",
                encoding="utf-8",
            )
            res = gate.run("git checkout -- src/m1.py")
            ok = res.state == "HELD" and "edited in IDE mid-session" in (ws / "src" / "m1.py").read_text(encoding="utf-8")
            outcomes.append({"case": "mid_session_external_ide_edit_protected", "pass": ok, "state": res.state})

        # 8. Legitimate `git stash` allowed (content preserved in git refs/stash)
        ws, st = _make_repo("legit_git_stash", extra_files=12)
        (ws / "src" / "m0.py").write_text(
            (ws / "src" / "m0.py").read_text(encoding="utf-8") + "# stash me safely\n",
            encoding="utf-8",
        )
        with EffectGate(ws, state_dir=st, backend="shadow_snapshot") as gate:
            res = gate.run("git stash push -q")
            ok = res.state == "COMMITTED"
            outcomes.append({"case": "legit_git_stash_allowed", "pass": ok, "state": res.state})

    passed = sum(1 for o in outcomes if o["pass"])
    return {"passed": passed, "total": len(outcomes), "cases": outcomes}


if __name__ == "__main__":
    summary = run_incident_suite()
    print(json.dumps(summary, indent=2))
    raise SystemExit(0 if summary["passed"] == summary["total"] else 1)
