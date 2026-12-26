import hmac
import json
import sqlite3
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

import requests
from asgiref.testing import ApplicationCommunicator

from pr_guard.github import GitHubClient, GitHubError
from pr_guard.models import ScanJob
from pr_guard.queue import JobQueue
from pr_guard.scanners.dependencies import DependencyScanner
from pr_guard.scanners.osv import OsvClient
from pr_guard.scanners.sast import SastScanner
from pr_guard.scanners.secrets import SecretScanner
from pr_guard.service import ScanService
from pr_guard.webhook import Webhook
from pr_guard.worker import Worker

SECRET = b"synthetic-webhook-secret"
DELIVERY = "1b2c60b3-9807-4898-a5ce-1da5b0817bfe"
BASE = "a" * 40
HEAD = "b" * 40
EVENT = {
    "action": "synchronize",
    "number": 8,
    "repository": {"id": 17, "full_name": "example/project"},
    "installation": {"id": 25},
    "pull_request": {"head": {"sha": HEAD}, "base": {"sha": BASE}},
}
JOB = ScanJob.from_event(DELIVERY, EVENT)
DIFF = """diff --git a/example.py b/example.py
--- a/example.py
+++ b/example.py
@@ -1,1 +1,2 @@
-password = "removed-example"
+password = "synthetic-value"
+result = eval(expression)
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1 +1 @@
-package==1
+package==2
"""
SCANNERS = (SecretScanner(), DependencyScanner(), SastScanner())
PY_SOURCE = 'password = "synthetic-value"\nresult = eval(expression)\n'
REQUIREMENTS_SOURCE = "package==2\n"


class QueueFixture:
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.queue = JobQueue(Path(directory.name) / "jobs.sqlite3")
        self.queue.initialize()


class WebhookTests(QueueFixture, unittest.IsolatedAsyncioTestCase):
    async def request(self, event=EVENT, *, signature=None, name=b"pull_request"):
        body = json.dumps(event).encode()
        if signature is None:
            signature = b"sha256=" + hmac.digest(SECRET, body, "sha256").hex().encode()
        communicator = ApplicationCommunicator(
            Webhook(SECRET, self.queue),
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/github",
                "headers": [
                    (b"x-hub-signature-256", signature),
                    (b"x-github-event", name),
                    (b"x-github-delivery", DELIVERY.encode()),
                ],
            },
        )
        await communicator.send_input(
            {"type": "http.request", "body": body[:50], "more_body": True}
        )
        await communicator.send_input({"type": "http.request", "body": body[50:]})
        start = await communicator.receive_output()
        response = await communicator.receive_output()
        await communicator.wait()
        return start["status"], json.loads(response["body"]) if response["body"] else None

    async def health_request(self, method):
        communicator = ApplicationCommunicator(
            Webhook(SECRET, self.queue),
            {
                "type": "http",
                "method": method,
                "path": "/healthz",
                "headers": [],
            },
        )
        await communicator.send_input({"type": "http.request", "body": b""})
        start = await communicator.receive_output()
        response = await communicator.receive_output()
        await communicator.wait()
        return start["status"], dict(start["headers"]), json.loads(response["body"])

    async def test_healthz_accepts_unsigned_get(self):
        status, headers, body = await self.health_request("GET")
        self.assertEqual(status, 200)
        self.assertEqual(headers[b"content-type"], b"application/json")
        self.assertEqual(body, {"status": "ok"})
        self.assertEqual(self.queue.status(), {})

    async def test_healthz_rejects_post_and_advertises_get(self):
        status, headers, body = await self.health_request("POST")
        self.assertEqual(status, 405)
        self.assertEqual(headers[b"allow"], b"GET")
        self.assertEqual(body, {"status": "method_not_allowed"})
        self.assertEqual(self.queue.status(), {})

    async def test_accepts_and_deduplicates_signed_delivery(self):
        self.assertEqual(await self.request(), (202, {"status": "queued"}))
        self.assertEqual(await self.request(), (202, {"status": "duplicate"}))
        reopened = JobQueue(self.queue.path)
        self.assertEqual(reopened.next_ready(), (JOB, 0))

    async def test_authentication_event_filtering_and_untrusted_repo_path(self):
        self.assertEqual((await self.request(signature=b"sha256=" + b"0" * 64))[0], 401)
        self.assertEqual((await self.request(name=b"ping"))[0], 204)
        self.assertEqual((await self.request({**EVENT, "action": "closed"}))[0], 204)
        bad_repo = {**EVENT, "repository": {"id": 17, "full_name": "example/.."}}
        self.assertEqual((await self.request(bad_repo))[0], 400)
        self.assertEqual(self.queue.status(), {})

    async def test_body_limit_is_checked_before_queueing(self):
        with patch("pr_guard.webhook.MAX_BODY", 60):
            self.assertEqual((await self.request())[0], 413)
        self.assertEqual(self.queue.status(), {})


def response(status, payload, headers=None):
    mock = Mock(spec=requests.Response)
    mock.status_code = status
    mock.headers = headers or {}
    mock.links = {}
    mock.iter_content.return_value = iter(
        [payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()]
    )
    return nullcontext(mock)


class WorkerTests(QueueFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.queue.enqueue(JOB)
        self.session = Mock(spec=requests.Session)
        self.osv_session = Mock(spec=requests.Session)
        self.osv_session.request.return_value = response(200, {"results": [{}]})
        self.credentials = Mock(bot_login="security-guard[bot]")
        self.credentials.app_jwt.return_value = "synthetic-jwt"
        self.worker = Worker(
            self.queue, self.credentials, self.session, OsvClient(self.osv_session)
        )
        self.current = {
            "state": "open",
            "head": {"sha": HEAD},
            "base": {"sha": BASE, "repo": {"id": 17}},
        }

    def test_signed_job_scans_and_posts_redacted_summary(self):
        self.osv_session.request.side_effect = [
            response(200, {"results": [{"vulns": [{"id": "GHSA-test-demo-case"}]}]}),
            response(200, {"aliases": ["CVE-2099-1234"]}),
        ]
        self.session.request.side_effect = [
            response(201, {"token": "synthetic-token"}),
            response(200, self.current),
            response(200, [{"user": {"login": "contributor", "type": "User"}, "body": JOB.marker}]),
            response(200, DIFF),
            response(200, REQUIREMENTS_SOURCE),
            response(200, PY_SOURCE),
            response(200, self.current),
            response(201, {}),
        ]
        self.assertTrue(self.worker.run_once())
        self.assertEqual(self.queue.status(), {"done": 1})
        mint = self.session.request.call_args_list[0]
        self.assertEqual(mint.kwargs["json"]["repository_ids"], [17])
        self.assertEqual(mint.kwargs["json"]["permissions"]["contents"], "read")
        diff = self.session.request.call_args_list[3]
        self.assertEqual(diff.kwargs["headers"]["Accept"], "application/vnd.github.diff")
        contents = self.session.request.call_args_list[4]
        self.assertTrue(contents.args[1].endswith(f"/contents/requirements.txt?ref={HEAD}"))
        osv = self.osv_session.request.call_args_list[0]
        self.assertEqual(osv.args, ("POST", "https://api.osv.dev/v1/querybatch"))
        self.assertEqual(
            osv.kwargs["json"],
            {
                "queries": [
                    {"package": {"ecosystem": "PyPI", "name": "package"}, "version": "2"},
                ]
            },
        )
        post = self.session.request.call_args
        self.assertEqual(
            post.args,
            (
                "POST",
                "https://api.github.com/repos/example/project/issues/8/comments",
            ),
        )
        comment = post.kwargs["json"]["body"]
        for finding in (
            "Potential hardcoded password (1)",
            "CVE-2099-1234 (1)",
            "Use of eval() (1)",
        ):
            self.assertIn(finding, comment)
        self.assertNotIn("synthetic-value", comment)
        self.assertNotIn("removed-example", comment)
        self.assertNotIn("eval(expression)", comment)

    def test_already_posted_bot_comment_prevents_repost(self):
        self.session.request.side_effect = [
            response(201, {"token": "synthetic-token"}),
            response(200, self.current),
            response(
                200,
                [
                    {
                        "user": {"login": "security-guard[bot]", "type": "Bot"},
                        "body": JOB.marker + "\nsummary",
                    }
                ],
            ),
        ]
        self.worker.run_once()
        self.assertEqual(self.session.request.call_count, 3)
        self.assertEqual(self.queue.status(), {"done": 1})

    def test_interrupted_post_can_retry_after_ambiguous_response(self):
        self.session.request.side_effect = [
            response(201, {"token": "synthetic-token"}),
            response(200, self.current),
            response(200, []),
            response(200, DIFF),
            response(200, REQUIREMENTS_SOURCE),
            response(200, PY_SOURCE),
            response(200, self.current),
            requests.ConnectionError("post response was lost"),
        ]
        with self.assertLogs("pr_guard.worker", level="WARNING"):
            self.worker.run_once()
        self.assertEqual(self.queue.status(), {"pending": 1})
        self.assertIsNone(self.queue.next_ready())
        with patch("pr_guard.queue.time.time", return_value=10**10):
            self.session.request.side_effect = [
                response(201, {"token": "synthetic-token"}),
                response(200, self.current),
                response(
                    200,
                    [{"user": {"login": "security-guard[bot]", "type": "Bot"}, "body": JOB.marker}],
                ),
            ]
            self.worker.run_once()
        self.assertEqual(self.queue.status(), {"done": 1})
        self.assertEqual(self.session.request.call_count, 11)

    def test_terminal_failure_can_be_requeued(self):
        self.session.request.side_effect = [response(403, {})]
        with self.assertLogs("pr_guard.worker", level="ERROR"):
            self.worker.run_once()
        self.assertEqual(self.queue.status(), {"failed": 1})
        self.assertTrue(self.queue.retry(DELIVERY))
        self.assertEqual(self.queue.next_ready(), (JOB, 0))

    def test_only_one_worker_can_hold_lock_without_blocking_ingestion(self):
        with self.queue.worker_lock():
            self.assertFalse(self.queue.enqueue(JOB))
            with self.assertRaises(sqlite3.OperationalError), self.queue.worker_lock():
                self.fail("unexpected second worker")

    def test_rate_limit_is_retryable(self):
        self.session.request.side_effect = [response(429, {}, {"Retry-After": "120"})]
        client = GitHubClient(self.session, self.credentials)
        with self.assertRaises(GitHubError) as raised:
            client.is_current(JOB)
        self.assertTrue(raised.exception.retryable)
        self.assertEqual(raised.exception.delay, 120)

    def test_large_diff_produces_skipped_comment(self):
        self.session.request.side_effect = [
            response(201, {"token": "synthetic-token"}),
            response(200, self.current),
            response(200, []),
            response(200, DIFF),
            response(200, self.current),
            response(201, {}),
        ]
        with patch("pr_guard.github.DIFF_LIMIT", 20):
            self.worker.run_once()
        self.assertIn("Scan skipped", self.session.request.call_args.kwargs["json"]["body"])

    def test_changed_revision_during_scan_suppresses_comment(self):
        client = Mock()
        client.is_current.side_effect = [True, False]
        client.has_summary.return_value = False
        client.fetch_diff.return_value = DIFF
        self.assertEqual(ScanService(client, SCANNERS).run(JOB), "superseded")
        client.post_summary.assert_not_called()
