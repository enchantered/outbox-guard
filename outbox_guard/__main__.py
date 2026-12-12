"""CLI, self-contained demo, and HTTP microservice + interactive inspector for outbox_guard."""

from __future__ import annotations

import argparse
import html
import json
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from .core import OutboxGuard, verify_signature


class _DemoTargetHandler(BaseHTTPRequestHandler):
    deliveries = 0
    mode = "ok"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if _DemoTargetHandler.mode == "hang":
            time.sleep(0.4)
        _DemoTargetHandler.deliveries += 1
        out = json.dumps({"received_deliveries": _DemoTargetHandler.deliveries, "bytes": len(body)}).encode("utf-8")
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        except BrokenPipeError:
            pass


def run_demo() -> dict:
    """Run an end-to-end local simulation of idempotency, mid-flight crash blocking, and offline flush."""
    _DemoTargetHandler.deliveries = 0
    _DemoTargetHandler.mode = "ok"
    target = ThreadingHTTPServer(("127.0.0.1", 0), _DemoTargetHandler)
    t = threading.Thread(target=target.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{target.server_port}/webhook"
    guard = OutboxGuard(":memory:", signing_secret="demo-secret")
    try:
        r1 = guard.dispatch("order-101", url, {"event": "crm.sync", "amount": 499})
        r2 = guard.dispatch("order-101", url, {"event": "crm.sync", "amount": 499})
        _DemoTargetHandler.mode = "hang"
        r3 = guard.dispatch("order-102", url, {"event": "underwrite.submit"}, timeout_s=0.1)
        r4 = guard.dispatch("order-102", url, {"event": "underwrite.submit"}, timeout_s=1.0)
        r5 = guard.resolve_uncertain("order-102", "sent", "Confirmed downstream receipt")
        _DemoTargetHandler.mode = "ok"
        guard.enqueue_offline("offline-201", url, {"event": "ble.relay.sync"})
        flushed = guard.flush_queued()
        return {
            "first_dispatch": r1["action"],
            "duplicate_retry": r2["action"],
            "midflight_timeout": r3["action"],
            "blocked_blind_retry": r4["action"],
            "resolved_status": r5["status"],
            "offline_flushed": flushed[0]["action"],
            "total_downstream_hits": _DemoTargetHandler.deliveries,
            "stats": guard.stats()["counts"],
        }
    finally:
        target.shutdown()
        target.server_close()


def serve_http(host: str, port: int, db_path: str, secret: str) -> None:
    guard = OutboxGuard(db_path, signing_secret=secret)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _json(self, payload: object, code: int = 200) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _html(self, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/stats":
                self._json(guard.stats())
                return
            st = guard.stats()
            rows = "".join(
                f"<tr><td><code>{html.escape(r['idempotency_key'])}</code></td>"
                f"<td><code>{html.escape(r['status'])}</code></td><td>{r['attempts']}</td>"
                f"<td>{html.escape(r['detail'])}</td></tr>"
                for r in st["recent"]
            )
            self._html(
                f"<!doctype html><html><body style='font-family:system-ui;background:#0d1117;color:#e6edf3;padding:24px'>"
                f"<h2>outbox-guard Microservice</h2>"
                f"<p>Counts: <code>{html.escape(json.dumps(st['counts']))}</code></p>"
                f"<form method='post' action='/ui/demo'><button>Run Self-Test Simulation</button></form>"
                f"<table border='1' cellpadding='6' style='margin-top:14px;border-collapse:collapse'>"
                f"<tr><th>Key</th><th>Status</th><th>Attempts</th><th>Detail</th></tr>{rows}</table></body></html>"
            )

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 65536))
            if self.path == "/ui/demo":
                res = run_demo()
                self._json(res)
                return
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except json.JSONDecodeError:
                self._json({"error": "Invalid JSON"}, 400)
                return
            if self.path == "/v1/dispatch":
                key = self.headers.get("Idempotency-Key") or body.get("idempotency_key", "")
                if not key or not body.get("target_url"):
                    self._json({"error": "idempotency_key and target_url required"}, 400)
                    return
                try:
                    self._json(guard.dispatch(key, body["target_url"], body.get("payload", {})))
                except ValueError as exc:
                    self._json({"error": str(exc)}, 409)
                return
            if self.path.startswith("/v1/claims/") and self.path.endswith("/resolve"):
                key = self.path.split("/")[3]
                try:
                    self._json(guard.resolve_uncertain(key, body.get("outcome", ""), body.get("note", "")))
                except (KeyError, ValueError) as exc:
                    self._json({"error": str(exc)}, 400)
                return
            self._json({"error": "Not found"}, 404)

    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"[outbox-guard] serving on http://{host}:{port} (db={db_path})", flush=True)
    srv.serve_forever()


def main() -> None:
    p = argparse.ArgumentParser(prog="outbox-guard", description="Idempotent outbox & webhook guard microservice.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="Run self-contained idempotency & crash-recovery demo")
    srv = sub.add_parser("serve", help="Start HTTP microservice & outbox inspector UI")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8790)
    srv.add_argument("--db", default="outbox.db")
    srv.add_argument("--secret", default=os.environ.get("OUTBOX_SECRET", "dev-outbox-secret"))

    ver = sub.add_parser("verify-sig", help="Verify an X-Outbox-Signature header")
    ver.add_argument("--secret", required=True)
    ver.add_argument("--timestamp", required=True)
    ver.add_argument("--signature", required=True)
    ver.add_argument("--body", required=True)

    ns = p.parse_args()
    if ns.cmd == "demo":
        print(json.dumps(run_demo(), indent=2))
    elif ns.cmd == "serve":
        serve_http(ns.host, ns.port, ns.db, ns.secret)
    elif ns.cmd == "verify-sig":
        ok = verify_signature(ns.secret, ns.timestamp, ns.body.encode("utf-8"), ns.signature, max_skew_s=0)
        print(json.dumps({"valid": ok}))
        raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
