"""Tests for Linux overlay backend: cross-platform unit tests + real Linux bwrap execution."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from effectgate import EffectGate
from effectgate.backends.linux_overlay import (
    LinuxOverlayBackend,
    _bounded_tree_size,
    build_bwrap_argv,
    collect_secret_masks,
)
from effectgate.models import PolicyConfig


def test_bwrap_argv_masks_secrets_and_defaults_to_no_net(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_rsa").write_text("PRIVATE", encoding="utf-8")
    (home / ".netrc").write_text("machine example", encoding="utf-8")

    cfg = PolicyConfig(mask_secrets=True, allow_network=False)
    masks = collect_secret_masks(home, cfg)
    assert (home / ".ssh", True) in masks
    assert (home / ".netrc", False) in masks

    argv = build_bwrap_argv(
        "echo hi",
        cwd=tmp_path,
        allow_network=cfg.allow_network,
        secret_masks=masks,
    )
    assert "--unshare-net" in argv
    assert "--tmpfs" in argv and str(home / ".ssh") in argv
    assert "/dev/null" in argv and str(home / ".netrc") in argv


def test_bounded_tree_size_early_stops_at_cap(tmp_path: Path) -> None:
    big = tmp_path / "big"
    big.mkdir()
    for i in range(60):
        (big / f"f{i}.txt").write_text("x", encoding="utf-8")
    count, _ = _bounded_tree_size(big, cap=15)
    assert count == 15


@pytest.mark.linux_overlay
def test_real_linux_overlay_execution_and_secret_masking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux only")
    backend = LinuxOverlayBackend()
    ok, reason = backend.is_available(tmp_path / "scratch")
    if not ok:
        pytest.skip(f"Linux overlay unavailable: {reason}")

    fake_home = tmp_path / "home"
    (fake_home / ".ssh").mkdir(parents=True)
    (fake_home / ".ssh" / "id_rsa").write_text("SECRET_PRIVATE_KEY", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "keep.txt").write_text("hello\n", encoding="utf-8")
    with EffectGate(ws, state_dir=tmp_path / "state", backend="linux_overlay") as gate:
        res = gate.run("echo created > new.txt")
        assert res.state == "COMMITTED"
        assert (ws / "new.txt").read_text(encoding="utf-8").strip() == "created"
        gate.rollback(res.tx_id)
        assert not (ws / "new.txt").exists()

        # Verify ~/.ssh is masked inside the sandbox.
        sec = gate.run(f"cat {fake_home / '.ssh' / 'id_rsa'}")
        assert "SECRET_PRIVATE_KEY" not in sec.stdout
