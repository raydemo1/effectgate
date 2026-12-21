"""Zero-dependency local Web Approval & Audit Replay Console for EffectGate.

Provides a clean visual control plane for reviewing held diffs, triggering
one-click approve/discard/rollback, and running live interactive demos without
needing any external web framework or frontend build step.
"""
from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .gate import EffectGate

CONSOLE_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>EffectGate Control Plane</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --green:#3fb950; --red:#f85149; --amber:#d29922; --blue:#58a6ff; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); }
  header { padding:16px 24px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; }
  h1 { margin:0; font-size:18px; letter-spacing:0.3px; }
  .pill { font-size:12px; padding:3px 10px; border-radius:999px; border:1px solid var(--border); color:var(--muted); margin-left:8px; }
  .pill.ok { border-color:var(--green); color:var(--green); }
  .pill.warn { border-color:var(--amber); color:var(--amber); }
  main { max-width:1100px; margin:20px auto; padding:0 20px 40px; display:grid; gap:18px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card h2 { margin:0 0 12px; font-size:14px; text-transform:uppercase; color:var(--muted); letter-spacing:0.6px; }
  .runbar { display:flex; gap:8px; }
  input[type=text] { flex:1; background:#0d1117; border:1px solid var(--border); color:var(--fg); padding:10px 12px; border-radius:8px; font-family:ui-monospace,monospace; font-size:13px; }
  button { background:#21262d; color:var(--fg); border:1px solid var(--border); padding:8px 14px; border-radius:8px; cursor:pointer; font-size:13px; font-weight:500; }
  button:hover { border-color:var(--blue); }
  button.primary { background:#238636; border-color:#2ea043; }
  button.danger { background:#da3633; border-color:#f85149; }
  button.amber { background:#9e6a03; border-color:#d29922; }
  .tx { border:1px solid var(--border); border-radius:8px; padding:12px; margin-bottom:10px; background:#0d1117; }
  .tx-head { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
  .cmd { font-family:ui-monospace,monospace; font-size:13px; color:var(--blue); }
  .meta { font-size:12px; color:var(--muted); margin-top:4px; }
  pre.diff { background:#010409; border:1px solid var(--border); border-radius:6px; padding:10px; overflow:auto; font-size:12px; line-height:1.45; margin:10px 0; }
  .diff-add { color:var(--green); }
  .diff-del { color:var(--red); }
  .empty { color:var(--muted); font-size:13px; }
</style>
</head>
<body>
<header>
  <div><strong>EffectGate</strong> <span id="backend-pill" class="pill">loading...</span> <span id="ws-pill" class="pill"></span></div>
  <button onclick="refresh()">Refresh</button>
</header>
<main>
  <section class="card">
    <h2>Interactive Transactional Runner</h2>
    <div class="runbar">
      <input id="cmd-input" type="text" placeholder="Run a shell command inside EffectGate (e.g. git checkout -- . or echo hi > demo.txt)" />
      <button class="primary" onclick="runCmd()">Execute</button>
    </div>
    <div id="run-out" class="meta" style="margin-top:8px;"></div>
  </section>
  <section class="card">
    <h2>Held Transactions (Awaiting Human Decision)</h2>
    <div id="held-list" class="empty">None</div>
  </section>
  <section class="card">
    <h2>Audit Timeline & Instant CAS Rollback</h2>
    <div id="audit-list" class="empty">No transactions yet</div>
  </section>
</main>
<script>
function esc(s){return (s||'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
function fmtDiff(lines){
  return lines.map(l=>{
    if(l.trimStart().startsWith('+') && !l.trimStart().startsWith('+++')) return '<span class="diff-add">'+esc(l)+'</span>';
    if(l.trimStart().startsWith('-') && !l.trimStart().startsWith('---')) return '<span class="diff-del">'+esc(l)+'</span>';
    return esc(l);
  }).join('\\n');
}
async function api(path, method='GET', body=null){
  const res = await fetch(path, {method, headers:{'Content-Type':'application/json'}, body: body?JSON.stringify(body):null});
  return await res.json();
}
async function refresh(){
  const st = await api('/api/state');
  const bp = document.getElementById('backend-pill');
  bp.textContent = st.diagnostics.active_backend + (st.diagnostics.pre_exec_isolated ? ' (CoW isolated)' : ' (shadow)');
  bp.className = 'pill ' + (st.diagnostics.pre_exec_isolated ? 'ok' : 'warn');
  document.getElementById('ws-pill').textContent = st.diagnostics.workspace;
  const heldEl = document.getElementById('held-list');
  if(!st.held.length){ heldEl.innerHTML = '<div class="empty">No held transactions.</div>'; }
  else {
    heldEl.innerHTML = st.held.map(h=>`
      <div class="tx">
        <div class="tx-head">
          <span class="cmd">$ ${esc(h.command)}</span>
          <div>
            <button class="primary" onclick="act('${h.tx_id}','approve')">Approve & Apply</button>
            <button class="danger" onclick="act('${h.tx_id}','discard')">Discard</button>
          </div>
        </div>
        <div class="meta">ID: ${esc(h.tx_id)} | Reason: ${esc((h.verdict.reasons||[]).join('; '))}</div>
        <pre class="diff">${fmtDiff(h.review_lines||[])}</pre>
      </div>`).join('');
  }
  const audEl = document.getElementById('audit-list');
  if(!st.audit.length){ audEl.innerHTML = '<div class="empty">No transactions yet.</div>'; }
  else {
    audEl.innerHTML = st.audit.map(a=>`
      <div class="tx">
        <div class="tx-head">
          <span class="cmd">$ ${esc(a.command || '(decision)')}</span>
          <div>
            <span class="pill ${a.state==='COMMITTED'?'ok':(a.state==='HELD'?'warn':'')}">${esc(a.state)}</span>
            ${a.rollback_available && a.state==='COMMITTED' ? `<button class="amber" onclick="act('${a.tx_id}','rollback')">Rollback</button>` : ''}
          </div>
        </div>
        <div class="meta">ID: ${esc(a.tx_id)} | Backend: ${esc(a.backend||'')} | Exec: ${a.duration_ms||0}ms | Gate Overhead: ${a.overhead_ms||0}ms ${a.reasons&&a.reasons.length?'| '+esc(a.reasons.join('; ')):''}</div>
      </div>`).join('');
  }
}
async function runCmd(){
  const input = document.getElementById('cmd-input');
  const cmd = input.value.trim();
  if(!cmd) return;
  document.getElementById('run-out').textContent = 'Running...';
  const res = await api('/api/run', 'POST', {command: cmd});
  document.getElementById('run-out').textContent = `state=${res.state} rc=${res.returncode} overhead=${res.overhead_ms}ms ${res.notice||''}`;
  input.value = '';
  refresh();
}
async function act(txId, op){
  const res = await api(`/api/tx/${encodeURIComponent(txId)}/${op}`, 'POST', {});
  document.getElementById('run-out').textContent = JSON.stringify(res);
  refresh();
}
refresh();
</script>
</body>
</html>
"""


def make_handler(gate: EffectGate) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/" or path == "/index.html":
                body = CONSOLE_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/api/state":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "diagnostics": gate.diagnostics(),
                        "held": gate.list_held(),
                        "audit": gate.wal.read_audit(limit=50),
                    },
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                body = self._read_json()
                if path == "/api/run":
                    cmd = str(body.get("command", "")).strip()
                    if not cmd:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "command required"})
                        return
                    res = gate.run(cmd)
                    self._send_json(HTTPStatus.OK, res.to_dict())
                    return
                parts = [p for p in path.split("/") if p]
                if len(parts) == 4 and parts[0] == "api" and parts[1] == "tx":
                    tx_id, action = parts[2], parts[3]
                    if action == "approve":
                        self._send_json(HTTPStatus.OK, gate.approve(tx_id, decision="Approved via Web UI"))
                        return
                    if action == "discard":
                        self._send_json(HTTPStatus.OK, gate.discard(tx_id, decision="Discarded via Web UI"))
                        return
                    if action == "rollback":
                        self._send_json(HTTPStatus.OK, gate.rollback(tx_id))
                        return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    return Handler


def create_server(gate: EffectGate, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(gate))


def serve_ui(
    workspace: str | Path,
    *,
    state_dir: str | Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    backend: str = "auto",
) -> None:
    with EffectGate(workspace, state_dir=state_dir, backend=backend) as gate:
        server = create_server(gate, host=host, port=port)
        actual_port = server.server_address[1]
        print(f"EffectGate Control Plane listening at http://{host}:{actual_port} (workspace={gate.workspace})")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
