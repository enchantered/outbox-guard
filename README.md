# outbox-guard

Zero-dependency **Apache-2.0** idempotent outbox & webhook-guard microservice for agentic workflows, edge workers, CRM/underwriting pipelines, and offline-first relays.

## Why It Exists

When distributed workflows dispatch side-effecting HTTP calls (CRM writes, underwriting webhooks, e-commerce actions, digital-twin state syncs, or offline-queued messages), mid-flight timeouts or worker restarts leave callers guessing whether the request succeeded. Blind retries cause duplicate actions; dropping retries loses data.

`outbox-guard` solves this with:
- **SQLite WAL Durable Claim Ledger**: Claims every `Idempotency-Key` + SHA-256 payload digest *before* sending.
- **Crash-Safe `uncertain` State**: Mid-flight timeouts transition to `uncertain` and **block blind retries** until resolved (`POST /v1/claims/{key}/resolve`).
- **Cached Idempotent Replay**: Confirmed `sent` keys return the cached receipt without re-hitting downstream endpoints.
- **HMAC-SHA256 Signatures**: Signs every outbound dispatch (`X-Outbox-Timestamp`, `X-Outbox-Signature: v1=...`) with constant-time verification and replay-skew protection.
- **Offline Queue Mode**: Store actions offline (`enqueue_offline`) and flush exactly once (`flush_queued`) when connectivity returns.

## Quickstart

Requires Python 3.11+ (100% standard library — zero third-party runtime dependencies).

Run the 1-command end-to-end simulation:

```bash
python3 -m outbox_guard demo
```

Start the HTTP microservice & live outbox inspector UI (`http://127.0.0.1:8790`):

```bash
python3 -m outbox_guard serve --port 8790 --db outbox.db
```

Dispatch an idempotent signed webhook (`POST /v1/dispatch`):

```bash
curl -s -X POST http://127.0.0.1:8790/v1/dispatch \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: job-42' \
  -d '{"target_url":"https://httpbin.org/post","payload":{"event":"twin.sync"}}'
```

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
