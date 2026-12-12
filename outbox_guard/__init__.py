"""outbox_guard: Zero-dependency Apache-2.0 idempotent outbox & webhook guard microservice."""

from .core import OutboxGuard, sign_payload, verify_signature

__all__ = ["OutboxGuard", "sign_payload", "verify_signature"]
