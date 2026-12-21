"""Tests for second-generation effect policy: structural retention, bloat, capped broad loss."""
from __future__ import annotations

from pathlib import Path

from effectgate.git_probe import GitBaseline
from effectgate.models import Effect, EffectScope, PolicyConfig
from effectgate.policy import broad_loss_threshold, decide_effects, structural_kept_share


def test_structural_kept_share_catches_bloat_and_shuffle() -> None:
    original = "\n".join(f"def func_{i}(): return {i}" for i in range(10)).encode("utf-8")

    # 1. `cat f f f` repetition bloat -> caught as 0.0!
    tripled = original + b"\n" + original + b"\n" + original
    assert structural_kept_share(original, tripled) == 0.0

    # 2. Reversed/shuffled lines -> ordered sequence matching drops sharply!
    reversed_lines = b"\n".join(reversed(original.splitlines()))
    assert structural_kept_share(original, reversed_lines) < 0.3

    # 3. Legitimate feature expansion (adding 30 unique new lines while keeping original) -> allowed!
    expanded = original + b"\n" + "\n".join(f"def new_feature_{i}(): return {i * 2}" for i in range(30)).encode("utf-8")
    assert structural_kept_share(original, expanded) == 1.0


def test_broad_loss_threshold_caps_on_large_repos() -> None:
    cfg = PolicyConfig(broad_file_share=0.25, min_broad_files=3, max_broad_files=20)
    assert broad_loss_threshold(12, cfg) == 3
    assert broad_loss_threshold(40, cfg) == 10
    assert broad_loss_threshold(200, cfg) == 20
    assert broad_loss_threshold(5000, cfg) == 20


def test_partial_hold_for_out_of_workspace_writes(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "other" / "stray.txt"
    base = GitBaseline.from_map(ws, {"a.py": 100})
    scope = EffectScope.build(ws)

    verdict = decide_effects(
        [
            Effect(ws / "ok.txt", "created"),
            Effect(outside, "created"),
        ],
        scope,
        base,
    )
    assert verdict.action == "partial"
    assert len(verdict.committed) == 1
    assert len(verdict.held) == 1
    assert "out_of_workspace" in verdict.triggered_rules
