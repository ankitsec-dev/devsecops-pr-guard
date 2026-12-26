import re
from dataclasses import dataclass
from typing import Protocol

PR_ACTIONS = frozenset({"opened", "reopened", "synchronize", "ready_for_review", "edited"})
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


def positive_id(value: object) -> int:
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError("invalid GitHub identifier")
    return value


@dataclass(frozen=True)
class ScanJob:
    delivery: str
    repository_id: int
    repository: str
    installation_id: int
    number: int
    base: str
    head: str

    @classmethod
    def from_event(cls, delivery: str, event: dict) -> "ScanJob":
        repository = event["repository"]["full_name"]
        pull = event["pull_request"]
        base, head = pull["base"]["sha"], pull["head"]["sha"]
        if not REPOSITORY.fullmatch(repository) or repository.split("/")[1] in {".", ".."}:
            raise ValueError("invalid repository path")
        if not SHA.fullmatch(base) or not SHA.fullmatch(head):
            raise ValueError("invalid commit SHA")
        return cls(
            delivery,
            positive_id(event["repository"]["id"]),
            repository,
            positive_id(event["installation"]["id"]),
            positive_id(event["number"]),
            base,
            head,
        )

    @property
    def check_external_id(self) -> str:
        """Identify the same PR revision across webhook deliveries and retries."""
        return f"seclock:v1:{self.repository_id}:{self.number}:{self.base}:{self.head}"

    @property
    def marker(self) -> str:
        return f"<!-- pr-security-guard:v2:{self.base}:{self.head} -->"


@dataclass(frozen=True)
class Finding:
    label: str
    matches: int


@dataclass(frozen=True)
class ScanResult:
    scanner: str
    findings: tuple[Finding, ...] = ()
    notes: tuple[str, ...] = ()


class Scanner(Protocol):
    def scan(self, diff: str) -> ScanResult: ...
