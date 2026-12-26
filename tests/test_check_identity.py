import unittest
from dataclasses import replace
from uuid import uuid4

from pr_guard.models import ScanJob


class CheckIdentityTests(unittest.TestCase):
    def setUp(self):
        self.job = ScanJob(
            delivery=str(uuid4()),
            repository_id=17,
            repository="example/project",
            installation_id=25,
            number=8,
            base="a" * 40,
            head="b" * 40,
        )

    def test_redelivery_keeps_the_same_check_id(self):
        redelivery = replace(self.job, delivery=str(uuid4()))
        self.assertEqual(redelivery.check_external_id, self.job.check_external_id)

    def test_different_repository_pr_or_revision_changes_the_check_id(self):
        changes = {
            "repository_id": 18,
            "number": 9,
            "base": "c" * 40,
            "head": "d" * 40,
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                changed = replace(self.job, **{field: value})
                self.assertNotEqual(changed.check_external_id, self.job.check_external_id)

    def test_existing_comment_marker_is_preserved(self):
        expected = f"<!-- pr-security-guard:v2:{self.job.base}:{self.job.head} -->"
        self.assertEqual(self.job.marker, expected)
