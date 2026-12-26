import json
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import requests

from pr_guard.github import AppCredentials, GitHubClient, GitHubError
from pr_guard.models import ScanJob


def page(runs, more=False):
    return json.dumps({"check_runs": runs}).encode(), more


class CheckLookupTests(unittest.TestCase):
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
        credentials = Mock(spec=AppCredentials)
        credentials.app_id = "12345"
        self.client = GitHubClient(Mock(spec=requests.Session), credentials)
        self.token = self.enterContext(
            unittest.mock.patch.object(
                self.client, "_installation_token", return_value="synthetic-token"
            )
        )
        self.request = self.enterContext(unittest.mock.patch.object(self.client, "_request"))
        self.run_record = {
            "id": 101,
            "app": {"id": 12345},
            "name": "SecLock",
            "head_sha": self.job.head,
            "external_id": self.job.check_external_id,
        }

    def test_matching_run_returns_id_and_queries_all_runs_for_head(self):
        self.request.return_value = page([self.run_record])
        self.assertEqual(self.client.find_check_run(self.job), 101)
        self.token.assert_called_once_with(self.job)
        self.request.assert_called_once()
        method, url, token = self.request.call_args.args
        self.assertEqual(method, "GET")
        self.assertEqual(token, "synthetic-token")
        parsed = urlsplit(url)
        self.assertEqual(parsed.path, f"/repos/example/project/commits/{self.job.head}/check-runs")
        self.assertEqual(
            parse_qs(parsed.query),
            {
                "check_name": ["SecLock"],
                "filter": ["all"],
                "per_page": ["100"],
                "page": ["1"],
            },
        )

    def test_empty_page_returns_none(self):
        self.request.return_value = page([])
        self.assertIsNone(self.client.find_check_run(self.job))

    def test_ignores_other_apps_names_commits_and_revisions(self):
        self.request.return_value = page(
            [
                {**self.run_record, "app": {"id": 99999}},
                {**self.run_record, "name": "Another check"},
                {**self.run_record, "head_sha": "c" * 40},
                {**self.run_record, "external_id": "another-revision"},
            ]
        )
        self.assertIsNone(self.client.find_check_run(self.job))

    def test_follows_pagination_to_find_matching_run(self):
        self.request.side_effect = [
            page([{**self.run_record, "external_id": "older-revision"}], more=True),
            page([self.run_record]),
        ]
        self.assertEqual(self.client.find_check_run(self.job), 101)
        self.assertEqual(self.request.call_count, 2)
        second_url = self.request.call_args_list[1].args[1]
        self.assertEqual(parse_qs(urlsplit(second_url).query)["page"], ["2"])

    def test_invalid_matching_run_id_raises_error(self):
        self.request.return_value = page([{**self.run_record, "id": False}])
        with self.assertRaises(GitHubError) as raised:
            self.client.find_check_run(self.job)
        self.assertEqual(raised.exception.code, "github_invalid_check_run_id")
