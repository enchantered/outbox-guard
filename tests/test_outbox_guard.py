import json
import threading
import time
import unittest
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile

from outbox_guard import OutboxGuard, sign_payload, verify_signature
from outbox_guard.__main__ import run_demo


class _SinkHandler(BaseHTTPRequestHandler):
    hits = []
    delay = 0.0
    status_code = 200

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):  # noqa: N802
        if _SinkHandler.delay:
            time.sleep(_SinkHandler.delay)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        _SinkHandler.hits.append(
            {
                "key": self.headers.get("Idempotency-Key"),
                "ts": self.headers.get("X-Outbox-Timestamp"),
                "sig": self.headers.get("X-Outbox-Signature"),
                "body": body,
            }
        )
        try:
            self.send_response(_SinkHandler.status_code)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
        except BrokenPipeError:
            pass


class OutboxGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        _SinkHandler.hits = []
        _SinkHandler.delay = 0.0
        _SinkHandler.status_code = 200
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _SinkHandler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}/hook"

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def test_idempotent_dedup_and_hmac_signature(self) -> None:
        guard = OutboxGuard(":memory:", signing_secret="s3cr3t")
        first = guard.dispatch("k-1", self.url, {"job": "twin-sync"})
        second = guard.dispatch("k-1", self.url, {"job": "twin-sync"})
        self.assertEqual(first["action"], "sent")
        self.assertEqual(second["action"], "deduplicated_cached")
        self.assertEqual(len(_SinkHandler.hits), 1)
        hit = _SinkHandler.hits[0]
        self.assertTrue(verify_signature("s3cr3t", hit["ts"], hit["body"], hit["sig"]))

    def test_payload_mismatch_raises(self) -> None:
        guard = OutboxGuard(":memory:")
        guard.dispatch("k-2", self.url, {"step": 1})
        with self.assertRaises(ValueError):
            guard.dispatch("k-2", self.url, {"step": 2})

    def test_timeout_marks_uncertain_and_blocks_blind_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            guard = OutboxGuard(Path(td) / "outbox.db")
            _SinkHandler.delay = 0.35
            res = guard.dispatch("k-3", self.url, {"tx": 99}, timeout_s=0.05)
            self.assertEqual(res["action"], "uncertain")
            blocked = guard.dispatch("k-3", self.url, {"tx": 99}, timeout_s=1.0)
            self.assertEqual(blocked["action"], "blocked_uncertain_retry")
            resolved = guard.resolve_uncertain("k-3", "failed", "Verified missing downstream")
            self.assertEqual(resolved["status"], "failed")
            _SinkHandler.delay = 0.0
            retried = guard.dispatch("k-3", self.url, {"tx": 99}, timeout_s=1.0)
            self.assertEqual(retried["action"], "sent")

    def test_offline_queue_flush_and_demo(self) -> None:
        guard = OutboxGuard(":memory:")
        guard.enqueue_offline("off-1", self.url, {"msg": "queued"})
        flushed = guard.flush_queued()
        self.assertEqual(flushed[0]["action"], "sent")
        self.assertEqual(len(_SinkHandler.hits), 1)
        demo = run_demo()
        self.assertEqual(demo["duplicate_retry"], "deduplicated_cached")
        self.assertEqual(demo["blocked_blind_retry"], "blocked_uncertain_retry")
        self.assertEqual(demo["offline_flushed"], "sent")


if __name__ == "__main__":
    unittest.main()
