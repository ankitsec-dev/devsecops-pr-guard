import unittest
from unittest.mock import Mock, patch

import requests

from pr_guard.github import AppCredentials, GitHubClient, GitHubError
from pr_guard.models import ScanJob


class CheckPublishTests(unittest.TestCase):
    def setUp(self):
        self.job = ScanJob(
            delivery="1b2c60b3-9807-4898-a5ce-1da5b0817bfe",
            repository_id=17,
            repository="example/project",
            installation_id=25,
            number=8,
            base="a" * 40,
            head="b" * 40,
        )
        self.client = GitHubClient(Mock(spec=requests.Session), Mock(spec=AppCredentials))
        self.token = self.enterContext(
            patch.object(self.client, "_installation_token", return_value="synthetic-token")
        )
        self.request = self.enterContext(patch.object(self.client, "_request"))

    def test_completed_check_payload_for_each_conclusion(self):
        titles = {
            "success": "No findings in scanned scope",
            "failure": "Security findings detected",
            "neutral": "Scan skipped or coverage incomplete",
        }
        for conclusion, title in titles.items():
            with self.subTest(conclusion=conclusion):
                self.request.reset_mock()
                self.client.create_check_run(self.job, conclusion, "Synthetic scan summary")
                self.request.assert_called_once_with(
                    "POST",
                    "/repos/example/project/check-runs",
                    "synthetic-token",
                    payload={
                        "name": "SecLock",
                        "head_sha": self.job.head,
                        "external_id": self.job.check_external_id,
                        "status": "completed",
                        "conclusion": conclusion,
                        "output": {"title": title, "summary": "Synthetic scan summary"},
                    },
                    expected=201,
                    read=False,
                )

    def test_invalid_conclusion_is_rejected_before_authentication(self):
        with self.assertRaises(ValueError):
            self.client.create_check_run(self.job, "unknown", "Synthetic scan summary")
        self.token.assert_not_called()
        self.request.assert_not_called()

    def test_invalid_summary_is_rejected_before_authentication(self):
        for summary in ("", "   ", "x" * 65536):
            with self.subTest(length=len(summary)), self.assertRaises(ValueError):
                self.client.create_check_run(self.job, "success", summary)
        self.token.assert_not_called()
        self.request.assert_not_called()

    def test_github_error_reaches_the_worker_retry_handler(self):
        error = GitHubError("github_transport_error", retryable=True)
        self.request.side_effect = error
        with self.assertRaises(GitHubError) as raised:
            self.client.create_check_run(self.job, "failure", "Synthetic scan summary")
        self.assertIs(raised.exception, error)
        self.request.assert_called_once()
