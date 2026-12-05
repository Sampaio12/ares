"""ARES CLI — local only. Nothing is exposed on the network by default.

Usage:
  python -m ares scan examples/vulnerable.py
  python -m ares log --log examples/sample_auth.log --threshold 5
  ARES_HMAC_KEY=<key> python -m ares demo
  python -m ares ai "Summarise the risks of hardcoded secrets"
  python -m ares memory put fact python "Python 3.12"
  python -m ares memory get fact python
  python -m ares plan "audit the code" --target app.py
  python -m ares web --port 8080
  python -m ares audit --verify ares-audit.jsonl
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from ..agents.agents import CoordinatorAgent
from ..ai.engine import AIEngine
from ..audit.engine import AuditEngine
from ..core.config import Config
from ..core.orchestrator import Orchestrator
from ..db.store import open_memory_store
from ..intelligence.correlator import analyse_auth_log
from ..planner.planner import Planner
from ..policy.engine import PolicyEngine
from ..scanner.scanner import scan_file


def _build() -> Orchestrator:
    cfg = Config.from_env()
    return Orchestrator(policy=PolicyEngine(), audit=AuditEngine(cfg.hmac_key()))


def cmd_scan(args) -> int:
    findings = []
    for path in args.paths:
        if os.path.isdir(path):
            # Scan every Python file under a directory, skipping caches.
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d != "__pycache__"]
                for name in sorted(files):
                    if name.endswith(".py"):
                        findings.extend(scan_file(os.path.join(root, name)))
            continue
        try:
            findings.extend(scan_file(path))
        except OSError as exc:
            print(f"ares scan: cannot read {path}: {exc}", file=sys.stderr)
            return 2
    print(f"ares scan: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f['severity'].upper():8}] {f['rule_id']} {f['file']}:{f['line']} — {f['message']}")
    if args.format == "json":
        print(json.dumps(findings, indent=2))
    return 1 if findings and args.fail_on else 0


def cmd_log(args) -> int:
    result = analyse_auth_log(args.log, threshold=args.threshold)
    print(json.dumps(result, indent=2))
    return 0


def cmd_demo(args) -> int:
    """End-to-end demo of the fail-closed flow, with a fixed test key."""
    import os
    os.environ.setdefault("ARES_HMAC_KEY", "demo-key-do-not-use-in-production")
    orch = _build()
    coord = CoordinatorAgent()
    findings = coord.analyse({"scanner_findings": scan_file("examples/vulnerable.py")})
    print(f"Coordinator produced {len(findings)} finding(s).")
    if not findings:
        return 0
    proposal = coord.agents[1].propose(findings[0], "scan.network", "127.0.0.1")
    op = orch.propose(proposal)
    print(f"Proposed operation {op.operation_id} (action={op.action}).")
    try:
        orch.execute(op)
        print("ERROR: execution without approval should have been refused.")
        return 2
    except PermissionError as exc:
        print(f"Refused without approval (expected): {exc}")
    orch.policy.approve(op.operation_id, approver="human:marcelo")
    result = orch.execute(op)
    print(f"Executed after human approval: {result}")
    print(f"Audit chain valid: {orch.audit.verify_chain()} ({len(orch.audit.records)} records)")
    return 0


def cmd_ai(args) -> int:
    """Analyse a prompt with the local model, or the offline fallback."""
    engine = AIEngine()
    print(f"AI provider: {'ollama' if engine.available else 'fallback (Ollama not reachable)'}")
    result = engine.analyse(args.prompt)
    print(f"[{result.provider}] {result.text}")
    if result.fallback and result.reason:
        print(f"(fallback reason: {result.reason})")
    return 0


def cmd_memory(args) -> int:
    store, backend = open_memory_store()
    try:
        if args.action == "put":
            store.put(args.kind, args.key, args.value)
            print(f"stored [{backend}] {args.kind}/{args.key}")
        elif args.action == "get":
            value = store.get(args.kind, args.key)
            print(value if value is not None else "(not found)")
            return 0 if value is not None else 1
        elif args.action == "list":
            for entry in store.list(args.kind):
                print(f"{entry['kind']}/{entry['key']}: {entry['value']}")
        elif args.action == "delete":
            print("deleted" if store.delete(args.kind, args.key) else "(not found)")
        elif args.action == "search":
            # Query may come as --query "..." or as the positional argument.
            query = args.query or args.kind or ""
            if not query:
                print("usage: ares memory search <query>  (or --query <query>)")
                return 2
            for entry in store.search(query):
                print(f"{entry['kind']}/{entry['key']}: {entry['value']}")
    finally:
        store.close()
    return 0


def cmd_plan(args) -> int:
    store, backend = open_memory_store()
    try:
        planner = Planner(store=store)
        plan = planner.create_plan(args.goal, args.target)
        print(f"Plan {plan.plan_id} [{backend}] — {plan.goal}")
        for i, step in enumerate(plan.steps):
            flag = "needs approval" if step.needs_approval else "no approval needed"
            print(f"  {i + 1}. {step.action} → {step.target} [{step.risk}] ({flag})")
    finally:
        store.close()
    return 0


def cmd_web(args) -> int:
    from ..web.server import serve

    try:
        serve(host=args.host, port=args.port)
    except ValueError as exc:
        print(f"Web Console failed to start: {exc}")
        return 1
    return 0


def cmd_audit(args) -> int:
    """Verify a persisted audit chain (fail-closed: tampered = error)."""
    try:
        cfg = Config.from_env()
        key = cfg.hmac_key()
    except RuntimeError as exc:
        print(f"Audit verification FAILED: {exc}")
        return 1
    try:
        engine = AuditEngine.load(key, args.verify)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Audit verification FAILED: {exc}")
        return 1
    print(f"Audit chain valid: {len(engine.records)} record(s) in {args.verify}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ares", description="ARES — Autonomous Risk & Enterprise Security")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="Static scan of Python files")
    p.add_argument("paths", nargs="+")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("log", help="Analyse an SSH auth log (defensive use only)")
    p.add_argument("--log", required=True)
    p.add_argument("--threshold", type=int, default=5)
    p.set_defaults(func=cmd_log)

    p = sub.add_parser("demo", help="Run the fail-closed authorisation demo")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("ai", help="Analyse a prompt with the local model or offline fallback")
    p.add_argument("prompt")
    p.set_defaults(func=cmd_ai)

    p = sub.add_parser("memory", help="Persistent memory (SQLite by default, PostgreSQL if configured)")
    p.add_argument("action", choices=["put", "get", "list", "delete", "search"])
    p.add_argument("kind", nargs="?", default=None)
    p.add_argument("key", nargs="?", default=None)
    p.add_argument("value", nargs="?", default=None)
    p.add_argument("--query", default="")
    p.set_defaults(func=cmd_memory)

    p = sub.add_parser("plan", help="Decompose a goal into gated steps")
    p.add_argument("goal")
    p.add_argument("--target", default="target")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("web", help="Start the local Web Console (127.0.0.1 only)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.set_defaults(func=cmd_web)

    p = sub.add_parser("audit", help="Verify a persisted audit chain")
    p.add_argument("--verify", required=True)
    p.set_defaults(func=cmd_audit)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
