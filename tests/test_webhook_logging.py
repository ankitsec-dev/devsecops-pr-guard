import io
import json
import logging
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from asgiref.testing import ApplicationCommunicator

from pr_guard.webhook import create_app


class WebhookLoggingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "GITHUB_WEBHOOK_SECRET": "synthetic-test-secret",
                    "PR_GUARD_DB": str(Path(directory) / "test.sqlite3"),
                },
            )
        )
        # Use a fresh logger so create_app() cannot change shared handlers.
        logger = logging.Logger("pr_guard.webhook")  # noqa: LOG001
        self.enterContext(patch("pr_guard.webhook.LOG", logger))
        self.output = io.StringIO()
        with redirect_stderr(self.output):
            self.app = create_app()

    async def request(self, method, path):
        client = ApplicationCommunicator(
            self.app,
            {
                "type": "http",
                "method": method,
                "path": path,
                "headers": [],
            },
        )
        await client.send_input({"type": "http.request", "body": b""})
        start = await client.receive_output()
        await client.receive_output()
        await client.wait()
        return start["status"]

    async def test_successful_health_check_produces_no_application_log(self):
        self.assertEqual(await self.request("GET", "/healthz"), 200)
        self.assertEqual(self.output.getvalue(), "")

    async def test_unsigned_webhook_emits_one_json_warning(self):
        self.assertEqual(await self.request("POST", "/webhooks/github"), 401)
        lines = self.output.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("synthetic-test-secret", lines[0])
        entry = json.loads(lines[0])
        self.assertEqual(entry["logger"], "pr_guard.webhook")
        self.assertEqual(entry["level"], "WARNING")
        self.assertEqual(entry["event"], "webhook_rejected")
        self.assertEqual(entry["reason"], "invalid_signature")
