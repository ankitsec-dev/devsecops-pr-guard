import json
import logging
import sys
import unittest
from datetime import UTC, datetime

from pr_guard.logging_config import JsonFormatter


class JsonFormatterTests(unittest.TestCase):
    def test_retry_event_preserves_structured_fields_and_utc_timestamp(self):
        record = logging.LogRecord(
            name="pr_guard.worker",
            level=logging.WARNING,
            pathname="worker.py",
            lineno=1,
            msg="Retry scheduled",
            args=(),
            exc_info=None,
        )
        record.event = "scan_retry"
        record.delivery = "test-delivery"
        record.attempt = 2
        record.retry_in_seconds = 60
        record.reason = "github_rate_limit"

        entry = json.loads(JsonFormatter().format(record))
        timestamp = datetime.fromisoformat(entry.pop("timestamp"))
        self.assertEqual(timestamp.tzinfo, UTC)
        self.assertAlmostEqual(timestamp.timestamp(), record.created, delta=0.001)
        self.assertEqual(
            entry,
            {
                "level": "WARNING",
                "logger": "pr_guard.worker",
                "event": "scan_retry",
                "delivery": "test-delivery",
                "attempt": 2,
                "retry_in_seconds": 60,
                "reason": "github_rate_limit",
            },
        )

    def test_excludes_message_exception_details_and_unapproved_fields(self):
        secret = "synthetic-secret-for-test-only"
        try:
            raise ValueError(secret)
        except ValueError:
            record = logging.LogRecord(
                name="pr_guard.worker",
                level=logging.ERROR,
                pathname="worker.py",
                lineno=1,
                msg="Request failed with token %s",
                args=(secret,),
                exc_info=sys.exc_info(),
            )

        record.event = "scan_failed"
        record.exception_type = "ValueError"
        record.token = secret

        output = JsonFormatter().format(record)
        self.assertNotIn(secret, output)
        entry = json.loads(output)
        self.assertEqual(entry["exception_type"], "ValueError")
        self.assertEqual(
            set(entry),
            {
                "timestamp",
                "level",
                "logger",
                "event",
                "exception_type",
            },
        )

    def test_worker_emits_one_json_line(self):
        import io
        from contextlib import redirect_stderr
        from unittest.mock import patch

        from pr_guard.worker import configure_logging

        # Use a fresh logger so configure_logging() cannot change shared handlers.
        logger = logging.Logger("pr_guard.worker")  # noqa: LOG001
        output = io.StringIO()
        with patch("pr_guard.worker.LOG", logger), redirect_stderr(output):
            configure_logging()
            logger.warning(
                "Synthetic message: %s",
                "test-secret",
                extra={
                    "event": "scan_retry",
                    "delivery": "test-delivery",
                    "attempt": 2,
                    "retry_in_seconds": 60,
                    "reason": "github_rate_limit",
                },
            )

        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("test-secret", lines[0])
        entry = json.loads(lines[0])
        self.assertEqual(entry["logger"], "pr_guard.worker")
        self.assertEqual(entry["level"], "WARNING")
        self.assertEqual(entry["event"], "scan_retry")
        self.assertEqual(entry["delivery"], "test-delivery")
        self.assertEqual(entry["attempt"], 2)
        self.assertEqual(entry["retry_in_seconds"], 60)
        self.assertEqual(entry["reason"], "github_rate_limit")
