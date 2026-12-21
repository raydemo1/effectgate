"""Tests for the zero-dependency local Web Approval & Audit Replay Console."""
from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from effectgate import EffectGate
from effectgate.web_ui import create_server


def test_web_ui_state_run_and_rollback(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "init.txt").write_text("hello\n", encoding="utf-8")

    with EffectGate(ws, state_dir=tmp_path / "state", backend="shadow_snapshot") as gate:
        server = create_server(gate, host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. HTML page loads.
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                html = resp.read().decode("utf-8")
                assert "EffectGate Control Plane" in html

            # 2. Execute command via POST /api/run.
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/run",
                data=json.dumps({"command": "python -c \"open('web.txt','w').write('hi')\""}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                run_data = json.loads(resp.read().decode("utf-8"))
                assert run_data["state"] == "COMMITTED"
                tx_id = run_data["tx_id"]
            assert (ws / "web.txt").exists()

            # 3. Roll back via POST /api/tx/<tx_id>/rollback.
            rb_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/tx/{tx_id}/rollback",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(rb_req) as resp:
                rb_data = json.loads(resp.read().decode("utf-8"))
                assert rb_data["state"] == "ROLLED_BACK"
            assert not (ws / "web.txt").exists()
        finally:
            server.shutdown()
            server.server_close()
