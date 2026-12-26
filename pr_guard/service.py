from typing import Protocol

from .models import ScanJob, Scanner, ScanResult


class DiffUnavailable(Exception):
    """The requested diff cannot be scanned."""


class PullRequestClient(Protocol):
    def is_current(self, job: ScanJob) -> bool: ...
    def has_summary(self, job: ScanJob) -> bool: ...
    def fetch_diff(self, job: ScanJob) -> str: ...
    def post_summary(self, job: ScanJob, payload: dict[str, str]) -> None: ...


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
        if self.client.has_summary(job):
            return "already_posted"
        try:
            diff = self.client.fetch_diff(job)
        except DiffUnavailable:
            results = None
        else:
            results = tuple(scanner.scan(diff) for scanner in self.scanners)
        if not self.client.is_current(job):
            return "superseded"
        self.client.post_summary(job, summary_payload(job, results))
        return "skipped_diff" if results is None else "posted"
