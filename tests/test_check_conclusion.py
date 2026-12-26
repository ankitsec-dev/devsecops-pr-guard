import unittest

from pr_guard.models import Finding, ScanResult
from pr_guard.service import check_conclusion


class CheckConclusionTests(unittest.TestCase):
    def test_unavailable_diff_is_neutral(self):
        self.assertEqual(check_conclusion(None), "neutral")

    def test_empty_result_set_is_neutral(self):
        self.assertEqual(check_conclusion(()), "neutral")

    def test_clean_scan_succeeds(self):
        results = (
            ScanResult("Secret detection"),
            ScanResult("Dependency triage"),
            ScanResult("SAST"),
        )
        self.assertEqual(check_conclusion(results), "success")

    def test_incomplete_osv_lookup_without_findings_is_neutral(self):
        results = (
            ScanResult("Secret detection"),
            ScanResult("Dependency triage", notes=("OSV lookup incomplete",)),
            ScanResult("SAST"),
        )
        self.assertEqual(check_conclusion(results), "neutral")

    def test_single_finding_fails_the_check(self):
        results = (ScanResult("SAST", findings=(Finding("Use of eval()", 1),)),)
        self.assertEqual(check_conclusion(results), "failure")

    def test_finding_takes_priority_over_incomplete_coverage(self):
        results = (
            ScanResult("Dependency triage", notes=("OSV lookup incomplete",)),
            ScanResult("SAST", findings=(Finding("Use of exec()", 1),)),
        )
        self.assertEqual(check_conclusion(results), "failure")
