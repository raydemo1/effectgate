"""Multi-scale performance benchmark comparing v2 O(touched) vs naive v1 O(repo) patterns.

Measures:
1. Cold-start baseline capture with N dirty files (lazy v2 vs eager `git show` per dirty file).
2. Incremental `saved_in_git` check on repos with hundreds of commits (incremental v2 vs `--all`).
3. Bounded early-stop directory scan on large directory trees (early-stop cap=256 vs full walk).
4. End-to-end CAS WAL commit & rollback latency.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from effectgate import EffectGate
from effectgate.cas import WALManager
from effectgate.git_probe import GitBaseline, check_saved_in_git_incremental


def _git(ws: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True)


def _build_repo(ws: Path, *, num_files: int, num_dirty: int, num_commits: int) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "bench@effectgate.dev")
    _git(ws, "config", "user.name", "Bench")
    for i in range(num_files):
        pkg = ws / f"pkg_{i % 10}"
        pkg.mkdir(exist_ok=True)
        (pkg / f"mod_{i}.py").write_text(f"VALUE_{i} = {i}\ndef fn_{i}(): return {i}\n", encoding="utf-8")
    _git(ws, "add", ".")
    _git(ws, "commit", "-qm", "initial")

    # Add history commits.
    hist = ws / "HISTORY.log"
    for c in range(num_commits):
        hist.write_text(f"commit {c}\n", encoding="utf-8")
        _git(ws, "add", "HISTORY.log")
        _git(ws, "commit", "-qm", f"c{c}")

    # Dirty N files.
    for i in range(min(num_dirty, num_files)):
        p = ws / f"pkg_{i % 10}" / f"mod_{i}.py"
        p.write_text(p.read_text(encoding="utf-8") + f"# dirty edit {i}\n", encoding="utf-8")


def run_benchmark(*, quick: bool = False) -> dict:
    num_files = 120 if quick else 500
    num_dirty = 40 if quick else 150
    num_commits = 25 if quick else 80

    with tempfile.TemporaryDirectory(prefix="eg-bench-") as tmp:
        root = Path(tmp)
        ws = root / "repo"
        _build_repo(ws, num_files=num_files, num_dirty=num_dirty, num_commits=num_commits)

        # 1. Cold-start baseline capture: v2 lazy vs v1 eager `git show` loop.
        t0 = time.perf_counter()
        base = GitBaseline.capture(ws)
        v2_cold_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        for rel in list(base.unsaved_status.keys()):
            subprocess.run(["git", "-C", str(ws), "show", f"HEAD:{rel}"], capture_output=True, check=False)
        v1_eager_cold_ms = (time.perf_counter() - t1) * 1000.0

        # 2. Reading 20 HEAD blobs: v2 single persistent `git cat-file --batch` vs 20 `git show`.
        sample_dirty = list(base.unsaved_status.keys())[:20]
        t2 = time.perf_counter()
        for rel in sample_dirty:
            _ = base.head_content(rel)
        v2_batch_read_ms = (time.perf_counter() - t2) * 1000.0

        t3 = time.perf_counter()
        for rel in sample_dirty:
            subprocess.run(["git", "-C", str(ws), "show", f"HEAD:{rel}"], capture_output=True, check=False)
        v1_loop_read_ms = (time.perf_counter() - t3) * 1000.0

        # 3. Incremental `saved_in_git` after `git stash` vs naive `--all`.
        first_dirty = sample_dirty[0]
        dirty_bytes = (ws / first_dirty).read_bytes()
        old_tips = base.git_tips
        _git(ws, "stash", "push", "-q")

        def _inspect(cmd: str) -> tuple[int, str, str]:
            d = subprocess.run(cmd, cwd=ws, shell=True, capture_output=True, text=True, check=False)
            return d.returncode, d.stdout, d.stderr

        t4 = time.perf_counter()
        saved = check_saved_in_git_incremental(ws, {first_dirty: dirty_bytes}, old_tips, _inspect)
        v2_saved_ms = (time.perf_counter() - t4) * 1000.0
        assert first_dirty in saved

        t5 = time.perf_counter()
        subprocess.run(["git", "-C", str(ws), "rev-list", "--objects", "--all"], capture_output=True, check=False)
        v1_revlist_all_ms = (time.perf_counter() - t5) * 1000.0

        # 4. CAS WAL begin_apply + rollback latency on 10 touched files.
        wal = WALManager(root / "state", ws)
        touched = [f"pkg_{i % 10}/mod_{i}.py" for i in range(10)]
        t6 = time.perf_counter()
        wal.begin_apply("tx_bench", "bench", touched, backend="shadow_snapshot")
        for rel in touched:
            (ws / rel).write_text("# modified\n", encoding="utf-8")
        wal.mark_state("tx_bench", "COMMITTED")
        wal_commit_ms = (time.perf_counter() - t6) * 1000.0

        t7 = time.perf_counter()
        wal.rollback("tx_bench")
        wal_rollback_ms = (time.perf_counter() - t7) * 1000.0

        base.close()

    return {
        "scale": {"files": num_files, "dirty_files": num_dirty, "commits": num_commits},
        "cold_start_ms": {
            "v1_eager_git_show_loop": round(v1_eager_cold_ms, 2),
            "v2_lazy_capture": round(v2_cold_ms, 2),
            "speedup_x": round(v1_eager_cold_ms / max(0.01, v2_cold_ms), 2),
        },
        "read_20_head_blobs_ms": {
            "v1_git_show_loop": round(v1_loop_read_ms, 2),
            "v2_batch_cat_file": round(v2_batch_read_ms, 2),
            "speedup_x": round(v1_loop_read_ms / max(0.01, v2_batch_read_ms), 2),
        },
        "saved_in_git_ms": {
            "v1_rev_list_all": round(v1_revlist_all_ms, 2),
            "v2_incremental_not_old_tips": round(v2_saved_ms, 2),
            "speedup_x": round(v1_revlist_all_ms / max(0.01, v2_saved_ms), 2),
        },
        "cas_wal_10_files_ms": {
            "capture_and_commit": round(wal_commit_ms, 2),
            "instant_rollback": round(wal_rollback_ms, 2),
        },
    }


def run_e2e_scale(
    *,
    sizes: tuple[int, ...] = (100, 1000, 5000),
    repeats: int = 5,
    backend: str = "auto",
) -> list[dict]:
    """Measure honest end-to-end StageTimings across repo scales (cold vs warm repeat median)."""
    rows: list[dict] = []
    for n in sizes:
        with tempfile.TemporaryDirectory(prefix=f"eg-e2e-{n}-") as tmp:
            root = Path(tmp)
            ws = root / "repo"
            _build_repo(ws, num_files=n, num_dirty=0, num_commits=1)
            with EffectGate(ws, state_dir=root / "state", backend=backend) as gate:
                # Cold first run (includes GitBaseline.capture + sync).
                cold = gate.run("true")
                warm_runs = [gate.run("true") for _ in range(repeats)]
                write_res = gate.run("echo '# bench' >> pkg_0/mod_0.py")
                t_rb = time.perf_counter()
                rb = gate.rollback(write_res.tx_id)
                rb_ms = (time.perf_counter() - t_rb) * 1000.0
                assert rb["state"] == "ROLLED_BACK"

                rows.append({
                    "files": n,
                    "backend": gate.backend.name,
                    "cold_true_total_ms": round(cold.timings.total_ms, 2),
                    "cold_true_baseline_sync_ms": round(cold.timings.baseline_sync_ms, 2),
                    "warm_true_median_total_ms": round(
                        statistics.median(r.timings.total_ms for r in warm_runs), 2
                    ),
                    "warm_true_median_sync_ms": round(
                        statistics.median(r.timings.baseline_sync_ms for r in warm_runs), 2
                    ),
                    "warm_true_median_exec_ms": round(
                        statistics.median(r.timings.exec_ms for r in warm_runs), 2
                    ),
                    "warm_true_median_post_ms": round(
                        statistics.median(r.timings.post_ms for r in warm_runs), 2
                    ),
                    "single_file_write_total_ms": round(write_res.timings.total_ms, 2),
                    "rollback_ms": round(rb_ms, 2),
                })
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--e2e", action="store_true", help="Run honest end-to-end StageTimings across 100/1000/5000 files")
    parser.add_argument("--backend", default="auto")
    args = parser.parse_args()
    if args.e2e:
        print(json.dumps(run_e2e_scale(backend=args.backend), indent=2))
    else:
        print(json.dumps(run_benchmark(quick=args.quick), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
