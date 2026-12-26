import asyncio
import hmac
import json
import logging
import os
import sqlite3
from pathlib import Path
from uuid import UUID

from .logging_config import JsonFormatter
from .models import PR_ACTIONS, ScanJob
from .queue import JobQueue

LOG = logging.getLogger(__name__)
MAX_BODY = 2 * 1024 * 1024


class Webhook:
    def __init__(self, secret: bytes, queue: JobQueue):
        self.secret = secret
        self.queue = queue

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return

                try:
                    await asyncio.to_thread(self.queue.initialize)
                except sqlite3.Error:
                    LOG.error(
                        "Queue initialization failed",
                        extra={
                            "event": "webhook_startup_failed",
                            "reason": "queue_unavailable",
                        },
                    )
                    await send(
                        {
                            "type": "lifespan.startup.failed",
                            "message": "Queue unavailable",
                        }
                    )
                    return

                LOG.info("Webhook ready", extra={"event": "webhook_ready"})
                await send({"type": "lifespan.startup.complete"})

        if scope["type"] != "http":
            raise RuntimeError("Only HTTP and ASGI lifespan are supported")

        status, result = await self.handle(scope, receive)

        if scope["path"] == "/webhooks/github" and 400 <= status < 500:
            LOG.warning(
                "Webhook request rejected",
                extra={"event": "webhook_rejected", "reason": result},
            )

        body = json.dumps({"status": result}).encode() if status != 204 else b""
        headers = [(b"content-type", b"application/json")] if body else []

        if status == 405:
            allowed = b"GET" if scope["path"] == "/healthz" else b"POST"
            headers.append((b"allow", allowed))

        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def handle(self, scope, receive) -> tuple[int, str]:
        if scope["path"] == "/healthz":
            if scope["method"] != "GET":
                return 405, "method_not_allowed"
            return 200, "ok"

        if scope["path"] != "/webhooks/github":
            return 404, "not_found"
        if scope["method"] != "POST":
            return 405, "method_not_allowed"

        fields = (b"x-hub-signature-256", b"x-github-event", b"x-github-delivery")
        headers = {}
        for key, value in scope["headers"]:
            if key in fields:
                if key in headers:
                    return 400, "duplicate_header"
                headers[key] = value

        signature = headers.get(b"x-hub-signature-256", b"")
        if len(signature) != 71 or not signature.startswith(b"sha256="):
            return 401, "invalid_signature"

        body = bytearray()
        try:
            async with asyncio.timeout(5):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return 400, "disconnected"
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > MAX_BODY:
                        return 413, "payload_too_large"
                    body.extend(chunk)
                    if not message.get("more_body"):
                        break
        except TimeoutError:
            return 408, "request_timeout"

        expected = b"sha256=" + hmac.digest(self.secret, body, "sha256").hex().encode("ascii")
        if not hmac.compare_digest(signature, expected):
            return 401, "invalid_signature"
        if headers.get(b"x-github-event") != b"pull_request":
            return 204, "ignored"

        try:
            delivery = str(UUID(headers[b"x-github-delivery"].decode("ascii")))
            event = json.loads(body)
            action = event["action"]
            if not isinstance(action, str):
                return 400, "invalid_event"
            if action not in PR_ACTIONS or (
                action == "edited" and "base" not in event.get("changes", {})
            ):
                return 204, "ignored"
            job = ScanJob.from_event(delivery, event)
        except (KeyError, TypeError, ValueError, RecursionError):
            return 400, "invalid_event"

        try:
            queued = await asyncio.to_thread(self.queue.enqueue, job)
        except sqlite3.Error:
            LOG.error(
                "Could not persist delivery",
                extra={
                    "event": "webhook_queue_failed",
                    "delivery": delivery,
                    "reason": "queue_unavailable",
                },
            )
            return 503, "queue_unavailable"

        outcome = "queued" if queued else "duplicate"
        LOG.info(
            "Webhook delivery processed",
            extra={
                "event": "webhook_delivery",
                "delivery": delivery,
                "outcome": outcome,
            },
        )
        return 202, outcome


def create_app() -> Webhook:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    LOG.handlers.clear()
    LOG.addHandler(handler)
    LOG.setLevel(logging.INFO)
    LOG.propagate = False

    secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "").encode()
    if not secret:
        raise RuntimeError("GITHUB_WEBHOOK_SECRET is required")
    return Webhook(secret, JobQueue(Path(os.environ.get("PR_GUARD_DB", "pr-guard.sqlite3"))))
