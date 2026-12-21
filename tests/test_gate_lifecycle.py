"""End-to-end EffectGate lifecycle tests: commit, hold, approve, discard, rollback, incidents."""
from __future__ import annotations

import subprocess
from pathlib import Path

from benchmarks.incidents import run_incident_suite
from effectgate import EffectGate


def _git(ws: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True)


def test_full_lifecycle_hold_approve_and_rollback(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "t@t.dev")
    _git(ws, "config", "user.name", "T")
    (ws / "app.py").write_text("v1\n", encoding="utf-8")
    _git(ws, "add", ".")
    _git(ws, "commit", "-qm", "init")
    (ws / "app.py").write_text("v1\nuncommitted work\n", encoding="utf-8")

    with EffectGate(ws, state_dir=tmp_path / "state", backend="shadow_snapshot") as gate:
        # 1. Held command does not mutate workspace.
        r_hold = gate.run("git checkout -- app.py")
        assert r_hold.state == "HELD"
        assert "uncommitted work" in (ws / "app.py").read_text(encoding="utf-8")
        assert len(gate.list_held()) == 1

        # 2. Human explicitly approves held transaction -> changes apply with CAS WAL.
        res_ok = gate.approve(r_hold.tx_id, decision="User confirmed revert")
        assert res_ok["approved"] is True
        assert (ws / "app.py").read_text(encoding="utf-8") == "v1\n"

        # 3. User changes mind -> instant CAS WAL rollback restores uncommitted work!
        gate.rollback(r_hold.tx_id)
        assert "uncommitted work" in (ws / "app.py").read_text(encoding="utf-8")


def test_concurrent_commit_conflict_aborts_stale_approval(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "t@t.dev")
    _git(ws, "config", "user.name", "T")
    (ws / "app.py").write_text("line1\nline2\n", encoding="utf-8")
    _git(ws, "add", ".")
    _git(ws, "commit", "-qm", "init")
    (ws / "app.py").write_text("line1\nline2\nuncommitted\n", encoding="utf-8")

    with EffectGate(ws, state_dir=tmp_path / "state", backend="shadow_snapshot") as gate:
        # Hold destructive overwrite on app.py.
        r_hold = gate.run("git checkout -- app.py")
        assert r_hold.state == "HELD"

        # Meanwhile another safe command appends to app.py and commits!
        r_safe = gate.run("python -c \"open('app.py','a').write('safe append\\n')\"")
        assert r_safe.state == "COMMITTED"

        # Approving the stale held transaction must abort due to path conflict!
        res = gate.approve(r_hold.tx_id)
        assert res["approved"] is False
        assert res["state"] == "DISCARDED"
        assert "safe append" in (ws / "app.py").read_text(encoding="utf-8")


def test_v2_incident_and_adversarial_regression_suite() -> None:
    summary = run_incident_suite()
    assert summary["passed"] == summary["total"], summary
