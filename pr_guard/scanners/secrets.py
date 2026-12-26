import math
import re
from collections import Counter

from ..models import Finding, ScanResult
from .diff import additions

AWS_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
AWS_SECRET = re.compile(
    r"""\baws_secret_access_key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])""",
    re.IGNORECASE,
)
TOKEN = re.compile(
    r"(?<![\w-])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,100}"
    r"|xox[baprs]-[A-Za-z0-9-]{15,120}|glpat-[A-Za-z0-9_-]{20,100})(?![\w-])"
)
KEY_HEADER = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
ASSIGNMENT = re.compile(
    r"""\b(?:[a-z0-9_-]{1,80}[_-])?(?P<key>pass(?:word|wd)|pwd|api[_-]?key|"""
    r"""(?:access[_-]?|auth[_-]?|session[_-]?)token|secret)["']?\s*[:=]\s*"""
    r"""(?:(?P<quote>["'])(?P<quoted>[^\r\n]{6,256}?)(?P=quote)|"""
    r"""(?P<bare>[A-Za-z0-9_./+~!@$%^-]{6,256})(?=[ \t]*(?:[#;]|$)))""",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"^(?:changeme|replace[_-]?me|your[_-]|example|dummy|placeholder|\$\{|\{\{|<)"
    r"|^(?:none|null|undefined|true|false)$",
    re.IGNORECASE,
)


def entropy(value: str) -> float:
    return -sum(
        (frequency / len(value)) * math.log2(frequency / len(value))
        for frequency in Counter(value).values()
    )


class SecretScanner:
    def scan(self, diff: str) -> ScanResult:
        counts: Counter[str] = Counter()
        for line in additions(diff):
            for label, pattern in (
                ("AWS access key ID", AWS_ID),
                ("Provider access token", TOKEN),
                ("Private key header", KEY_HEADER),
            ):
                counts[label] += sum(1 for _ in pattern.finditer(line))
            counts["AWS secret access key"] += sum(
                entropy(match[1]) >= 3.5 for match in AWS_SECRET.finditer(line)
            )
            for match in ASSIGNMENT.finditer(line):
                value = match["quoted"] or match["bare"]
                if PLACEHOLDER.search(value) or TOKEN.fullmatch(value) or AWS_ID.fullmatch(value):
                    continue
                password = match["key"].lower() in {"password", "passwd", "pwd"}
                if password and entropy(value) >= 2.5:
                    counts["Potential hardcoded password"] += 1
                elif not password and len(value) >= 12 and entropy(value) >= 3.5:
                    counts["Potential high-entropy token"] += 1
        findings = tuple(Finding(label, count) for label, count in counts.items() if count)
        return ScanResult("Secret detection", findings)
