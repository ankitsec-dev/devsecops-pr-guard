import argparse
import json
import logging
import os
import signal
from pathlib import Path
from threading import Event
from uuid import UUID

import requests

from .github import AppCredentials, GitHubClient, GitHubError
from .logging_config import JsonFormatter
from .queue import JobQueue
from .scanners.dependencies import DependencyScanner
from .scanners.osv import OsvClient
from .scanners.sast import SastScanner
from .scanners.secrets import SecretScanner
from .service import ScanService

LOG = logging.getLogger("pr_guard.worker")
MAX_ATTEMPTS = 6


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    LOG.handlers.clear()
    LOG.addHandler(handler)
    LOG.setLevel(logging.INFO)
    LOG.propagate = False


class Worker:
    def __init__(
        self,
        queue: JobQueue,
        credentials: AppCredentials,
        session: requests.Session,
        osv: OsvClient | None = None,
    ):
        self.queue = queue
        self.credentials = credentials
        self.session = session
        self.osv = osv

    def run_once(self) -> bool:
        item = self.queue.next_ready()
        if item is None:
            return False

        job, previous_attempts = item
        attempts = previous_attempts + 1
        client = GitHubClient(self.session, self.credentials)
        context = {"delivery": job.delivery, "attempt": attempts}

        def read_file(path: str) -> str | None:
            return client.fetch_file(job, path)

        scanners = (
            SecretScanner(),
            DependencyScanner(read_file, self.osv),
            SastScanner(read_file),
        )
        service = ScanService(client, scanners)

        try:
            outcome = service.run(job)
        except GitHubError as error:
            if error.retryable and attempts < MAX_ATTEMPTS:
                delay = max(30 * (2**previous_attempts), error.delay)
                self.queue.finish(job.delivery, attempts, "pending", error.code, delay)
                LOG.warning(
                    "Scan retry scheduled",
                    extra={
                        **context,
                        "event": "scan_retry",
                        "retry_in_seconds": delay,
                        "reason": error.code,
                    },
                )
            else:
                self.queue.finish(job.delivery, attempts, "failed", error.code)
                LOG.error(
                    "Scan failed",
                    extra={
                        **context,
                        "event": "scan_failed",
                        "reason": error.code,
                    },
                )
        # Isolate unexpected scan failures so the worker can process the next job.
        except Exception as error:  # noqa: BLE001
            # External response bodies and scanner inputs can contain credentials.
            self.queue.finish(job.delivery, attempts, "failed", "processing_error")
            LOG.error(
                "Scan failed",
                extra={
                    **context,
                    "event": "scan_failed",
                    "reason": "processing_error",
                    "exception_type": type(error).__name__,
                },
            )
        else:
            self.queue.finish(job.delivery, attempts, "done", outcome)
            LOG.info(
                "Scan finished",
                extra={
                    **context,
                    "event": "scan_finished",
                    "outcome": outcome,
                },
            )
        return True


def main() -> None:
    configure_logging()
    parser = argparse.ArgumentParser(description="Run or inspect the PR Security Guard worker")
    parser.add_argument("command", nargs="?", choices=("run", "status", "retry"), default="run")
    parser.add_argument("delivery", nargs="?")
    args = parser.parse_args()

    queue = JobQueue(Path(os.environ.get("PR_GUARD_DB", "pr-guard.sqlite3")))
    queue.initialize()

    if args.command == "status":
        print(json.dumps(queue.status()))
        return

    if args.command == "retry":
        try:
            delivery = str(UUID(args.delivery or ""))
        except ValueError:
            parser.error("retry requires a valid delivery UUID")
        if not queue.retry(delivery):
            parser.exit(1, "No matching failed delivery\n")
        return

    credentials = AppCredentials.load(
        os.environ.get("GITHUB_APP_ID", ""),
        os.environ.get("GITHUB_APP_BOT_LOGIN", ""),
        os.environ.get("GITHUB_APP_PRIVATE_KEY_FILE", ""),
    )

    stop = Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())

    with queue.worker_lock(), requests.Session() as session, requests.Session() as osv_session:
        session.trust_env = False
        osv_session.trust_env = False
        worker = Worker(queue, credentials, session, OsvClient(osv_session))
        LOG.info("Worker ready", extra={"event": "worker_ready"})

        while not stop.is_set():
            if not worker.run_once():
                stop.wait(1)


if __name__ == "__main__":
    main()
