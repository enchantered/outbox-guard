"""Durable SQLite WAL idempotency ledger, HMAC webhook signer, and crash-safe dispatcher."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS outbox_claims (
    idempotency_key TEXT PRIMARY KEY,
    target_url TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'pending', 'sent', 'uncertain', 'failed')),
    http_status INTEGER NOT NULL DEFAULT 0,
    response_body TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def sign_payload(secret: str, timestamp: str, body_bytes: bytes) -> str:
    """Compute an HMAC-SHA256 signature (`v1=<hex>`) over `timestamp.body`."""
    msg = timestamp.encode("utf-8") + b"." + body_bytes
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def verify_signature(secret: str, timestamp: str, body_bytes: bytes, header_value: str, max_skew_s: int = 300) -> bool:
    """Verify HMAC-SHA256 webhook signature and optional replay window."""
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False
    if max_skew_s > 0 and abs(int(time.time()) - ts_int) > max_skew_s:
        return False
    expected = sign_payload(secret, timestamp, body_bytes)
    return hmac.compare_digest(expected, (header_value or "").strip())


class OutboxGuard:
    """Crash-safe idempotent HTTP dispatcher & offline outbox queue backed by SQLite WAL."""

    def __init__(self, db_path: str | Path = ":memory:", signing_secret: str = "dev-outbox-secret") -> None:
        self.db_path = str(db_path)
        self.signing_secret = signing_secret
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False) if self.db_path == ":memory:" else None
        with self._connect() as conn:
            conn.executescript(SCHEMA)
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = self._mem_conn if self._mem_conn is not None else sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM outbox_claims GROUP BY status").fetchall()
            recent = [
                dict(r)
                for r in conn.execute(
                    "SELECT idempotency_key, target_url, status, http_status, attempts, detail, updated_at "
                    "FROM outbox_claims ORDER BY updated_at DESC, rowid DESC LIMIT 12"
                ).fetchall()
            ]
        return {"counts": {r["status"]: r["cnt"] for r in rows}, "recent": recent}

    def enqueue_offline(self, idempotency_key: str, target_url: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Store an offline action locally so it can be flushed exactly once when connectivity returns."""
        body_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(body_bytes).hexdigest()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM outbox_claims WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            if existing:
                if existing["payload_sha256"] != digest:
                    raise ValueError("Idempotency-Key reused with different payload")
                return {"action": "replayed_existing", **dict(existing)}
            conn.execute(
                """
                INSERT INTO outbox_claims (idempotency_key, target_url, payload_sha256, payload_json, status, detail)
                VALUES (?, ?, ?, ?, 'queued', 'Queued offline')
                """,
                (idempotency_key, target_url, digest, body_bytes.decode("utf-8")),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM outbox_claims WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
        return {"action": "queued", **dict(row)}

    def dispatch(
        self,
        idempotency_key: str,
        target_url: str,
        payload: dict[str, Any],
        *,
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        """
        Dispatch a webhook/tool action with durable pre-send claiming:
        - `sent`: returns cached receipt on retry without re-firing target.
        - `pending` / `uncertain`: blocks blind retry to prevent duplicate side effects.
        - `failed` / `queued` / new: executes signed HTTP POST and records outcome.
        """
        body_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(body_bytes).hexdigest()

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM outbox_claims WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            if existing:
                if existing["payload_sha256"] != digest:
                    raise ValueError("Idempotency-Key conflict: payload digest mismatch")
                st = existing["status"]
                if st == "sent":
                    return {"action": "deduplicated_cached", **dict(existing)}
                if st in ("pending", "uncertain"):
                    return {"action": "blocked_uncertain_retry", **dict(existing)}
                conn.execute(
                    "UPDATE outbox_claims SET status='pending', attempts=attempts+1, detail='Claimed for retry', updated_at=datetime('now') WHERE idempotency_key=?",
                    (idempotency_key,),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO outbox_claims (idempotency_key, target_url, payload_sha256, payload_json, status, attempts, detail)
                    VALUES (?, ?, ?, ?, 'pending', 1, 'Claimed pre-send')
                    """,
                    (idempotency_key, target_url, digest, body_bytes.decode("utf-8")),
                )
            conn.commit()

        ts = str(int(time.time()))
        sig = sign_payload(self.signing_secret, ts, body_bytes)
        req = urllib.request.Request(
            target_url,
            data=body_bytes,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Idempotency-Key": idempotency_key,
                "X-Outbox-Timestamp": ts,
                "X-Outbox-Signature": sig,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                resp_body = resp.read().decode("utf-8", errors="replace")[:1000]
                code = int(resp.status)
            new_status = "sent" if 200 <= code < 300 else "failed"
            detail = f"Delivered HTTP {code}"
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            resp_body = exc.read().decode("utf-8", errors="replace")[:1000]
            new_status = "failed"
            detail = f"Target returned HTTP {code}"
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            # Network/timeout after socket write could mean target received it: mark uncertain!
            code = 0
            resp_body = ""
            new_status = "uncertain"
            detail = f"Mid-flight network/timeout error (blocked auto-retry): {exc}"

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE outbox_claims
                SET status = ?, http_status = ?, response_body = ?, detail = ?, updated_at = datetime('now')
                WHERE idempotency_key = ?
                """,
                (new_status, code, resp_body, detail[:300], idempotency_key),
            )
            conn.commit()
            final = conn.execute("SELECT * FROM outbox_claims WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
        return {"action": new_status, **dict(final)}

    def flush_queued(self, timeout_s: float = 5.0) -> list[dict[str, Any]]:
        """Flush offline-queued items in FIFO order."""
        with self._connect() as conn:
            queued = conn.execute(
                "SELECT idempotency_key, target_url, payload_json FROM outbox_claims WHERE status = 'queued' ORDER BY rowid ASC"
            ).fetchall()
        results: list[dict[str, Any]] = []
        for r in queued:
            results.append(
                self.dispatch(
                    r["idempotency_key"],
                    r["target_url"],
                    json.loads(r["payload_json"]),
                    timeout_s=timeout_s,
                )
            )
        return results

    def resolve_uncertain(self, idempotency_key: str, outcome: str, note: str = "") -> dict[str, Any]:
        """Resolve an uncertain claim to `sent` (confirmed delivered) or `failed` (safe to retry)."""
        if outcome not in ("sent", "failed"):
            raise ValueError("outcome must be 'sent' or 'failed'")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM outbox_claims WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
            if not row:
                raise KeyError(f"Unknown key: {idempotency_key}")
            if row["status"] not in ("pending", "uncertain"):
                raise ValueError(f"Key {idempotency_key} is '{row['status']}', not pending/uncertain")
            conn.execute(
                "UPDATE outbox_claims SET status = ?, detail = ?, updated_at = datetime('now') WHERE idempotency_key = ?",
                (outcome, note or f"Manually resolved as {outcome}", idempotency_key),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM outbox_claims WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
        return dict(updated)
