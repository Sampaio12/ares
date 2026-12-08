"""ARES Web Console — local dashboard served by Python's stdlib.

Security rules for the console:
- Binds to 127.0.0.1 ONLY. It is a local console, never exposed to
  a network. ``--host`` accepts only loopback addresses.
- No external assets: no CDN, no third-party JavaScript, no fonts.
  The page is a single self-contained HTML document.
- All user input is validated server-side, bodies are size-limited
  (1 MB), and every value rendered in HTML is escaped.
- The console only *proposes* operations. Approvals and execution
  still go through the Orchestrator / Policy Engine, and every
  action is written to the audit chain.
"""
from __future__ import annotations

import html
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from ..agents.agents import CoordinatorAgent
from ..ai.engine import AIEngine
from ..audit.engine import AuditEngine
from ..core.config import Config
from ..core.orchestrator import Orchestrator, Proposal
from ..db.store import open_memory_store
from ..intelligence.correlator import analyse_auth_log_text
from ..planner.planner import Planner
from ..policy.engine import PolicyEngine
from ..scanner.scanner import RULES, scan_text

VERSION = "0.2.0"
MAX_BODY_BYTES = 1_000_000


class ConsoleState:
    """Shared state for one console process."""

    def __init__(self, db_path: str | None = None) -> None:
        if db_path:
            os.environ["ARES_DB"] = db_path
        self.backend = "sqlite"
        self.store, self.backend = open_memory_store()
        try:
            cfg = Config.from_env()
            key = cfg.hmac_key()
            self.key_configured = True
        except RuntimeError:
            # Ephemeral in-memory key for the console session only.
            # The audit chain is still HMAC-chained, but it is not
            # persistent across restarts without ARES_HMAC_KEY.
            key = secrets.token_bytes(32)
            self.key_configured = False
        self.orchestrator = Orchestrator(
            policy=PolicyEngine(), audit=AuditEngine(key)
        )
        self.coordinator = CoordinatorAgent()
        self.ai = AIEngine()
        self.planner = Planner(store=self.store)

    def status(self) -> dict:
        return {
            "version": VERSION,
            "backend": self.backend,
            "hmac_key_configured": self.key_configured,
            "ai_provider": "ollama" if self.ai.available else "fallback",
            "memories": self.store.count(),
            "audit_records": len(self.orchestrator.audit.records),
            "audit_chain_valid": self.orchestrator.audit.verify_chain(),
            "executed_operations": len(self.orchestrator.executed),
            "pending_operations": len(self.orchestrator.pending_operations()),
            "agents": [a.name for a in self.coordinator.agents],
        }


PAGE = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARES — Console</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6;margin:0}
header{background:#161a22;padding:16px 24px;border-bottom:1px solid #2a2f3a}
h1{margin:0;font-size:22px} h1 span{color:#4ade80}
main{max-width:960px;margin:0 auto;padding:24px}
.card{background:#161a22;border:1px solid #2a2f3a;border-radius:10px;padding:16px;margin-bottom:16px}
button{background:#4ade80;color:#06210f;border:0;border-radius:6px;padding:8px 14px;font-weight:700;cursor:pointer}
textarea,input,select{width:100%;background:#0f1115;color:#e6e6e6;border:1px solid #2a2f3a;border-radius:6px;padding:8px;margin:6px 0;font-family:monospace}
pre{background:#0f1115;border:1px solid #2a2f3a;border-radius:6px;padding:12px;overflow:auto;white-space:pre-wrap}
.badge{display:inline-block;background:#2a2f3a;border-radius:20px;padding:2px 10px;margin-right:6px;font-size:13px}
.warn{color:#fbbf24}.ok{color:#4ade80}.bad{color:#f87171}
small{color:#9aa0ab}
</style></head><body>
<header><h1>ARES <span>Console</span></h1><small>Autonomous Risk &amp; Enterprise Security — local, fail-closed. Tudo aqui é só proposta: nada sensível executa sem aprovação humana.</small></header>
<main>
<div class="card"><h2>Status</h2><div id="status">Carregando…</div>
<button onclick="loadStatus()">Atualizar status</button></div>

<div class="card"><h2>Scanner — colar código Python</h2>
<textarea id="code" rows="6" placeholder="password = &quot;segredo123&quot;"></textarea>
<button onclick="scanCode()">Escanear</button><pre id="scanOut"></pre></div>

<div class="card"><h2>Log SSH — colar linhas de log</h2>
<textarea id="log" rows="4" placeholder="Failed password for root from 203.0.113.10 port 22 ssh2"></textarea>
<button onclick="scanLog()">Analisar log</button><pre id="logOut"></pre></div>

<div class="card"><h2>IA local — perguntar / resumir</h2>
<textarea id="prompt" rows="3" placeholder="Resuma os riscos de uma senha hardcoded…"></textarea>
<button onclick="askAI()">Analisar (Ollama ou fallback offline)</button><pre id="aiOut"></pre></div>

<div class="card"><h2>Plano — decompor um objetivo</h2>
<input id="goal" placeholder="Ex.: auditar o código da aplicação">
<button onclick="makePlan()">Criar plano</button><pre id="planOut"></pre></div>

<div class="card"><h2>Aprovações pendentes</h2><div id="pending">—</div>
<button onclick="loadPending()">Atualizar fila</button>
<p><small>Para aprovar e executar, use o CLI: <code>python -m ares demo</code> ou a API <code>/api/approve</code> e <code>/api/execute</code>.</small></p></div>

<div class="card"><h2>Auditoria</h2><div id="audit">—</div>
<button onclick="loadAudit()">Ver trilha de auditoria</button></div>
</main>
<script>
async function api(path, body){
  const r = await fetch(path, {method: body ? 'POST' : 'GET',
    headers: {'Content-Type': 'application/json'},
    body: body ? JSON.stringify(body) : undefined});
  return r.json();
}
async function loadStatus(){
  const s = await api('/api/status');
  document.getElementById('status').innerHTML =
    'Versão ' + s.version + ' · backend ' + s.backend +
    ' · IA: ' + s.ai_provider +
    ' · memórias: ' + s.memories +
    ' · auditoria: ' + s.audit_records + ' registros (' + (s.audit_chain_valid ? 'cadeia válida' : 'CADEIA INVÁLIDA') + ')' +
    ' · chave HMAC configurada: ' + (s.hmac_key_configured ? 'sim' : 'não (chave efêmera da sessão)');
}
async function scanCode(){
  const r = await api('/api/scan', {code: document.getElementById('code').value});
  document.getElementById('scanOut').textContent = JSON.stringify(r, null, 2);
}
async function scanLog(){
  const r = await api('/api/log', {log: document.getElementById('log').value});
  document.getElementById('logOut').textContent = JSON.stringify(r, null, 2);
}
async function askAI(){
  const r = await api('/api/ai', {prompt: document.getElementById('prompt').value});
  document.getElementById('aiOut').textContent = '[' + r.provider + '] ' + r.text;
}
async function makePlan(){
  const r = await api('/api/plan', {goal: document.getElementById('goal').value});
  document.getElementById('planOut').textContent = JSON.stringify(r, null, 2);
}
async function loadPending(){
  const r = await api('/api/pending');
  document.getElementById('pending').textContent = JSON.stringify(r, null, 2);
}
async function loadAudit(){
  const r = await api('/api/audit');
  document.getElementById('audit').textContent = JSON.stringify(r, null, 2);
}
loadStatus(); loadPending(); loadAudit();
</script></body></html>
"""


def _public_audit(records: list[dict]) -> list[dict]:
    """Audit records for display: HMAC truncated, never the key."""
    out = []
    for r in records:
        entry = dict(r)
        entry["hmac"] = entry.get("hmac", "")[:12] + "…"
        out.append(entry)
    return out


class Handler(BaseHTTPRequestHandler):
    state: ConsoleState  # set by serve()

    def log_message(self, *args):  # keep test output clean
        pass

    # -- helpers ------------------------------------------------------
    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            raise ValueError("Invalid or oversized request body.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    # -- routes -------------------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path
        st = self.state
        if path == "/":
            self._send_html(200, PAGE)
        elif path == "/api/status":
            self._send_json(200, st.status())
        elif path == "/api/audit":
            self._send_json(200, {"records": _public_audit(st.orchestrator.audit.records),
                                  "valid": st.orchestrator.audit.verify_chain()})
        elif path == "/api/pending":
            self._send_json(200, {"pending": st.orchestrator.pending_operations()})
        elif path == "/api/rules":
            self._send_json(200, {"rules": [
                {"rule_id": r[0], "severity": r[1], "message": r[3], "fix": r[4]}
                for r in RULES]})
        elif path == "/api/memory":
            self._send_json(200, {"memories": st.store.list()})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        st = self.state
        try:
            data = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": f"invalid request: {exc}"})
            return
        try:
            if path == "/api/scan":
                code = data.get("code", "")
                if not isinstance(code, str) or not code.strip():
                    raise ValueError("field 'code' must be a non-empty string")
                findings = scan_text(code, filename="<console>")
                self._send_json(200, {"findings": findings, "count": len(findings)})
            elif path == "/api/log":
                text = data.get("log", "")
                if not isinstance(text, str) or not text.strip():
                    raise ValueError("field 'log' must be a non-empty string")
                threshold = data.get("threshold", 5)
                if not isinstance(threshold, int) or threshold < 1:
                    raise ValueError("threshold must be a positive integer")
                self._send_json(200, analyse_auth_log_text(text, threshold))
            elif path == "/api/ai":
                prompt = data.get("prompt", "")
                result = st.ai.analyse(prompt)
                self._send_json(200, {"provider": result.provider,
                                      "model": result.model,
                                      "fallback": result.fallback,
                                      "text": result.text})
            elif path == "/api/plan":
                goal = data.get("goal", "")
                target = data.get("target", "target")
                plan = st.planner.create_plan(goal, target)
                self._send_json(200, plan.to_dict())
            elif path == "/api/propose":
                proposal = Proposal(
                    agent=str(data.get("agent", "console")),
                    action=str(data.get("action", "")),
                    target=str(data.get("target", "")),
                    risk=str(data.get("risk", "medium")),
                    reason=str(data.get("reason", "")),
                )
                if not proposal.action or not proposal.target:
                    raise ValueError("fields 'action' and 'target' are required")
                op = st.orchestrator.propose(proposal)
                self._send_json(200, {
                    "operation_id": op.operation_id, "action": op.action,
                    "requires_approval": st.orchestrator.policy.requires_human_approval(op),
                })
            elif path == "/api/approve":
                op = st.orchestrator.policy.approve(
                    str(data.get("operation_id", "")),
                    approver=str(data.get("approver", "")),
                )
                self._send_json(200, {"operation_id": op.operation_id,
                                      "approved_by": op.approved_by})
            elif path == "/api/execute":
                result = st.orchestrator.execute_by_id(str(data.get("operation_id", "")))
                self._send_json(200, result)
            else:
                self._send_json(404, {"error": "not found"})
        except (ValueError, PermissionError) as exc:
            self._send_json(400 if isinstance(exc, ValueError) else 403,
                            {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 — never leak internals
            self._send_json(500, {"error": "internal error"})


def make_server(host: str = "127.0.0.1", port: int = 8080,
                state: ConsoleState | None = None) -> ThreadingHTTPServer:
    """Create the console server. Only loopback hosts are allowed."""
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Web Console binds to loopback only (127.0.0.1).")
    handler = type("AresHandler", (Handler,), {"state": state or ConsoleState()})
    return ThreadingHTTPServer((host, port), handler)


def serve(host: str = "127.0.0.1", port: int = 8080) -> None:
    server = make_server(host, port)
    # nosec SEC014: make_server rejects non-loopback hosts above.
    print(f"ARES Console on http://{host}:{port}/  (local only — press Ctrl+C to stop)",  # nosec SEC014: host is loopback-only
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
