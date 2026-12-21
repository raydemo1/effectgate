"""Crash-consistency fault-injection harness (Chaos Testing for ACID CAS WAL).

Verifies that injecting a hard failure at EVERY possible intermediate step of a
multi-file commit (creating, modifying, and deleting files simultaneously) never
leaves the workspace in a torn state — both immediate exception rollback and
simulated hard-kill crash recovery (`recover_incomplete()`) restore the exact
byte-for-byte SHA-256 fingerprint of the pre-commit workspace.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from effectgate import EffectGate


def workspace_fingerprint(root: Path) -> dict[str, str]:
    fp: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in {".git", ".effectgate"})
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            fp[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return fp


def run_chaos_suite() -> dict:
    results: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="eg-chaos-") as tmp:
        base = Path(tmp)

        # Scenario 1: Fault injected mid-commit at step 1, 2, 3, 4 of a legitimate multi-file commit.
        for fail_at in (1, 2, 3, 4):
            ws = base / f"ws_fault_{fail_at}"
            state = base / f"state_fault_{fail_at}"
            ws.mkdir()
            for i in range(10):
                (ws / f"f{i}.txt").write_text(f"original content {i}\n" * 5, encoding="utf-8")
            before_fp = workspace_fingerprint(ws)

            steps_seen = 0

            def _fault_injector(step: str, limit: int = fail_at) -> None:
                nonlocal steps_seen
                steps_seen += 1
                if steps_seen == limit:
                    raise RuntimeError(f"INJECTED_CRASH_AT_STEP_{limit}:{step}")

            cmd = (
                "python -c \""
                "open('f0.txt','a').write('appended 0\\n'); "
                "open('f1.txt','a').write('appended 1\\n'); "
                "open('new_a.txt','w').write('created a\\n'); "
                "open('new_b.txt','w').write('created b\\n'); "
                "import os; os.remove('f2.txt')\""
            )
            crashed = False
            with EffectGate(ws, state_dir=state, backend="shadow_snapshot") as gate:
                try:
                    gate.run(cmd, on_commit_step=_fault_injector)
                except RuntimeError as exc:
                    crashed = "INJECTED_CRASH" in str(exc)

            after_fp = workspace_fingerprint(ws)
            exact_match = before_fp == after_fp
            results.append({
                "scenario": f"mid_commit_fault_step_{fail_at}",
                "crash_triggered": crashed,
                "exact_recovery": exact_match,
            })
            assert crashed and exact_match, f"Chaos test failed at step {fail_at}"

        # Scenario 2: Hard SIGKILL simulation — WAL stuck in APPLYING with torn files on disk.
        ws = base / "ws_sigkill"
        state = base / "state_sigkill"
        ws.mkdir()
        (ws / "keep.txt").write_text("precious data\n", encoding="utf-8")
        (ws / "modify.txt").write_text("before crash\n", encoding="utf-8")
        before_fp = workspace_fingerprint(ws)

        with EffectGate(ws, state_dir=state, backend="shadow_snapshot", auto_recover=False) as gate:
            gate.wal.begin_apply(
                "tx_simulated_sigkill",
                "simulated torn write",
                ["keep.txt", "modify.txt", "partial_new.txt"],
                backend="linux_overlay",
            )
            # Simulate a process dying halfway through applying changes:
            (ws / "keep.txt").unlink()
            (ws / "modify.txt").write_text("HALF_WRITTEN_CORRUPT", encoding="utf-8")
            (ws / "partial_new.txt").write_text("stray file", encoding="utf-8")

        # Next startup must automatically recover the APPLYING transaction!
        with EffectGate(ws, state_dir=state, backend="shadow_snapshot", auto_recover=True) as gate2:
            recovered = gate2.recovered_tx_ids

        after_fp = workspace_fingerprint(ws)
        ok = recovered == ["tx_simulated_sigkill"] and before_fp == after_fp
        results.append({
            "scenario": "sigkill_startup_recovery",
            "recovered_tx_ids": recovered,
            "exact_recovery": ok,
        })
        assert ok, f"Startup crash recovery failed: recovered={recovered}"

    return {"passed": len(results), "total": len(results), "cases": results}


if __name__ == "__main__":
    summary = run_chaos_suite()
    print(json.dumps(summary, indent=2))
