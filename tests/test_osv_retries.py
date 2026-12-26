import unittest
from unittest.mock import Mock, patch

import requests
from test_flow import response

from pr_guard.scanners.osv import OsvClient, Package


class OsvRetryTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock(spec=requests.Session)
        self.client = OsvClient(self.session)
        self.package = Package("PyPI", "demo", "1.0.0")
        self.sleep = self.enterContext(patch("pr_guard.scanners.osv.time.sleep"))

    def test_timeout_then_success(self):
        self.session.request.side_effect = [
            requests.Timeout("Synthetic timeout"),
            response(200, {"results": [{}]}),
        ]
        self.assertEqual(self.client.query([self.package]), ({}, False))
        self.assertEqual(self.session.request.call_count, 2)

    def test_repeated_503_stops_after_three_attempts(self):
        self.session.request.side_effect = [response(503, {}) for _ in range(3)]
        self.assertEqual(self.client.query([self.package]), ({}, True))
        self.assertEqual(self.session.request.call_count, 3)

    def test_400_is_not_retried(self):
        self.session.request.return_value = response(400, {})
        self.assertEqual(self.client.query([self.package]), ({}, True))
        self.assertEqual(self.session.request.call_count, 1)
        self.sleep.assert_not_called()

    def test_429_honors_retry_after(self):
        self.session.request.side_effect = [
            response(429, {}, {"Retry-After": "2"}),
            response(200, {"results": [{}]}),
        ]
        self.assertEqual(self.client.query([self.package]), ({}, False))
        self.assertEqual(self.session.request.call_count, 2)
        self.sleep.assert_called_once_with(2)

    def test_429_beyond_deadline_stops_immediately(self):
        self.session.request.return_value = response(429, {}, {"Retry-After": "120"})
        self.assertEqual(self.client.query([self.package]), ({}, True))
        self.assertEqual(self.session.request.call_count, 1)
        self.sleep.assert_not_called()
