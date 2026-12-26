from typing import Protocol

from .models import ScanJob, Scanner, ScanResult


class DiffUnavailable(Exception):
    """The requested diff cannot be scanned."""


class PullRequestClient(Protocol):
    def is_current(self, job: ScanJob) -> bool: ...
    def has_summary(self, job: ScanJob) -> bool: ...
    def find_check_run(self, job: ScanJob) -> int | None: ...
    def fetch_diff(self, job: ScanJob) -> str: ...
    def post_summary(self, job: ScanJob, payload: dict[str, str]) -> None: ...
    def create_check_run(self, job: ScanJob, conclusion: str, summary: str) -> None: ...


def check_conclusion(results: tuple[ScanResult, ...] | None) -> str:
    """Choose the GitHub Check Run conclusion for a completed scan."""
    if not results:
        return "neutral"
    if any(result.findings for result in results):
        return "failure"
    if any(result.notes for result in results):
        return "neutral"
    return "success"


def summary_payload(job: ScanJob, results: tuple[ScanResult, ...] | None) -> dict[str, str]:
    lines = [
        job.marker,
        "### PR Security Guard",
        "",
        f"Head `{job.head[:12]}` · Base `{job.base[:12]}`",
        "",
    ]
    if results is None:
        lines.append("**Scan skipped.** The PR diff was unavailable or exceeded the scan limit.")
    elif not results:
        lines.append("**Scan incomplete.** No scanners returned results.")
    else:
        lines.extend(
            [
                "Advisory checks for changes in this pull request.",
                "",
                "| Check | Result |",
                "| --- | --- |",
            ]
        )
        for result in results:
            findings = ", ".join(
                f"{finding.label} ({finding.matches})" for finding in result.findings
            )
            summary = ([findings] if findings else []) + list(result.notes)
            lines.append(
                f"| {result.scanner} | {' · '.join(summary) or 'No findings in scanned scope'} |"
            )
    return {"body": "\n".join(lines)}


class ScanService:
    def __init__(self, client: PullRequestClient, scanners: tuple[Scanner, ...]):
        self.client = client
        self.scanners = scanners

    def run(self, job: ScanJob) -> str:
        if not self.client.is_current(job):
            return "superseded"

        has_comment = self.client.has_summary(job)
        check_id = self.client.find_check_run(job)
        if has_comment and check_id is not None:
            return "already_posted"

        try:
            diff = self.client.fetch_diff(job)
        except DiffUnavailable:
            results = None
        else:
            results = tuple(scanner.scan(diff) for scanner in self.scanners)

        if not self.client.is_current(job):
            return "superseded"

        payload = summary_payload(job, results)
        if not has_comment:
            self.client.post_summary(job, payload)

        if check_id is None:
            # The PR may have changed while GitHub was accepting the comment.
            if not has_comment and not self.client.is_current(job):
                return "superseded"

            # Keep the hidden deduplication marker exclusive to the PR comment.
            summary = payload["body"].removeprefix(job.marker + "\n")
            self.client.create_check_run(job, check_conclusion(results), summary)

        return "skipped_diff" if results is None else "posted"
