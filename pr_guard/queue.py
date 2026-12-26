import json
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import asdict
from pathlib import Path

from .models import ScanJob


class JobQueue:
    def __init__(self, path: Path):
        self.path = path.resolve()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=1)
        try:
            db.execute("PRAGMA synchronous=FULL")
        except sqlite3.Error:
            db.close()
            raise
        return db

    def initialize(self) -> None:
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL").fetchone()
            db.executescript("""
                CREATE TABLE IF NOT EXISTS jobs (
                    delivery TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    ready_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL DEFAULT 'pending',
                    outcome TEXT
                );
                CREATE INDEX IF NOT EXISTS ready_jobs ON jobs (state, ready_at);
            """)

    def enqueue(self, job: ScanJob) -> bool:
        with closing(self._connect()) as db, db:
            stored = db.execute(
                "INSERT INTO jobs (delivery, payload, ready_at) VALUES (?, ?, ?) "
                "ON CONFLICT (delivery) DO NOTHING",
                (job.delivery, json.dumps(asdict(job)), time.time()),
            )
            return stored.rowcount == 1

    @contextmanager
    def worker_lock(self):
        # Hold a separate database lock so ingestion can keep writing to the queue.
        lock_path = self.path.with_name(self.path.name + ".worker-lock")
        with closing(sqlite3.connect(lock_path, timeout=0)) as lock:
            lock.execute("BEGIN EXCLUSIVE")
            yield

    def next_ready(self) -> tuple[ScanJob, int] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT payload, attempts FROM jobs WHERE state = 'pending' AND ready_at <= ? "
                "ORDER BY ready_at, delivery LIMIT 1",
                (time.time(),),
            ).fetchone()
        if row is not None:
            return ScanJob(**json.loads(row[0])), row[1]
        return None

    def finish(self, delivery: str, attempts: int, state: str, outcome: str, delay=0) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "UPDATE jobs SET attempts = ?, state = ?, outcome = ?, ready_at = ? "
                "WHERE delivery = ?",
                (attempts, state, outcome, time.time() + delay, delivery),
            )

    def status(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            return dict(db.execute("SELECT state, count(*) FROM jobs GROUP BY state"))

    def retry(self, delivery: str) -> bool:
        with closing(self._connect()) as db, db:
            updated = db.execute(
                "UPDATE jobs SET attempts = 0, state = 'pending', outcome = NULL, ready_at = ? "
                "WHERE delivery = ? AND state = 'failed'",
                (time.time(), delivery),
            )
            return updated.rowcount == 1
