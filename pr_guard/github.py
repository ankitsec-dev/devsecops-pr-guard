import base64
import json
import os
import re
import time
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from tokenize import detect_encoding
from urllib.parse import quote, urlencode

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .models import ScanJob
from .service import DiffUnavailable

API = "https://api.github.com"
API_VERSION = "2026-03-10"
DIFF_LIMIT = 2 * 1024 * 1024
JSON_LIMIT = 8 * 1024 * 1024
FILE_LIMIT = 1024 * 1024
BOT_LOGIN = re.compile(r"[A-Za-z0-9-]+\[bot\]")


class GitHubError(Exception):
    def __init__(self, code: str, *, retryable: bool = False, delay: float = 0):
        super().__init__(code)
        self.code = code
        self.retryable = retryable
        self.delay = delay


def b64url(value: bytes) -> bytes:
    return base64.urlsafe_b64encode(value).rstrip(b"=")


@dataclass(frozen=True, repr=False)
class AppCredentials:
    app_id: str
    bot_login: str
    private_key: rsa.RSAPrivateKey

    @classmethod
    def load(cls, app_id: str, bot_login: str, key_path: str) -> "AppCredentials":
        if not app_id.isascii() or not app_id.isdecimal() or not BOT_LOGIN.fullmatch(bot_login):
            raise ValueError("Set GITHUB_APP_ID and GITHUB_APP_BOT_LOGIN")

        inline_key = os.environ.get("GITHUB_APP_PRIVATE_KEY", "").strip()
        if inline_key:
            # Support both multiline PEM and literal newline escapes.
            pem = inline_key.replace("\\n", "\n").encode("utf-8")
            source = "GITHUB_APP_PRIVATE_KEY"
        elif key_path.strip():
            source = "GITHUB_APP_PRIVATE_KEY_FILE"
            try:
                pem = Path(key_path).read_bytes()
            except OSError:
                raise ValueError(f"Could not read the key file specified by {source}") from None
        else:
            raise ValueError("Set GITHUB_APP_PRIVATE_KEY or GITHUB_APP_PRIVATE_KEY_FILE")

        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except (ValueError, TypeError):
            raise ValueError(f"Expected an unencrypted PEM private key in {source}") from None
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("Expected a GitHub App RSA private key of at least 2048 bits")
        return cls(app_id, bot_login, key)

    def app_jwt(self) -> str:
        now = int(time.time())
        header = b64url(b'{"alg":"RS256","typ":"JWT"}')
        claims = b64url(
            json.dumps({"iat": now - 60, "exp": now + 540, "iss": self.app_id}).encode()
        )
        signing_input = header + b"." + claims
        signature = self.private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return (signing_input + b"." + b64url(signature)).decode("ascii")


def check_status(response: requests.Response, expected: int, *, diff: bool) -> None:
    status = response.status_code
    if status == expected:
        return
    if diff and status in {406, 413}:
        raise DiffUnavailable
    headers = response.headers
    retry_after = headers.get("Retry-After", "")
    remaining = headers.get("X-RateLimit-Remaining")
    limited = status == 429 or (status == 403 and (retry_after or remaining == "0"))
    if limited:
        delay = int(retry_after) if retry_after.isascii() and retry_after.isdecimal() else 60
        reset = headers.get("X-RateLimit-Reset", "")
        if remaining == "0" and reset.isascii() and reset.isdecimal():
            delay = max(delay, int(reset) - time.time() + 1)
        raise GitHubError("github_rate_limit", retryable=True, delay=delay)
    raise GitHubError(f"github_http_{status}", retryable=status in {408, 409, 425} or status >= 500)


class GitHubClient:
    def __init__(self, session: requests.Session, credentials: AppCredentials):
        self.session = session
        self.credentials = credentials
        self._token: str | None = None

    def _request(
        self,
        method: str,
        path: str,
        token: str,
        *,
        payload: dict | None = None,
        expected: int = 200,
        diff: bool = False,
        read: bool = True,
        raw_file: bool = False,
    ) -> tuple[bytes, bool]:
        accept = "application/vnd.github+json"
        if diff:
            accept = "application/vnd.github.diff"
        elif raw_file:
            accept = "application/vnd.github.raw+json"
        headers = {
            "Accept": accept,
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "pr-security-guard/0.2",
        }
        limit = FILE_LIMIT if raw_file else (DIFF_LIMIT if diff else JSON_LIMIT)
        deadline = time.monotonic() + 30
        try:
            with self.session.request(
                method,
                API + path,
                headers=headers,
                json=payload,
                timeout=(3, 10),
                stream=True,
                allow_redirects=False,
            ) as response:
                check_status(response, expected, diff=diff)
                if not read:
                    return b"", False
                body = bytearray()
                for chunk in response.iter_content(chunk_size=16 * 1024):
                    if time.monotonic() > deadline:
                        raise GitHubError("github_response_timeout", retryable=True)
                    if len(body) + len(chunk) > limit:
                        if diff:
                            raise DiffUnavailable
                        if raw_file:
                            raise GitHubError("github_file_too_large")
                        raise GitHubError("github_json_too_large")
                    body.extend(chunk)
                return bytes(body), "next" in response.links
        except requests.RequestException:
            raise GitHubError("github_transport_error", retryable=True) from None

    def _installation_token(self, job: ScanJob) -> str:
        if self._token is None:
            body, _ = self._request(
                "POST",
                f"/app/installations/{job.installation_id}/access_tokens",
                self.credentials.app_jwt(),
                expected=201,
                payload={
                    "repository_ids": [job.repository_id],
                    "permissions": {
                        "pull_requests": "write",
                        "contents": "read",
                        "checks": "write",
                    },
                },
            )
            token = json.loads(body)["token"]
            if not isinstance(token, str) or not token:
                raise GitHubError("github_invalid_token")
            self._token = token
        return self._token

    def is_current(self, job: ScanJob) -> bool:
        body, _ = self._request(
            "GET", f"/repos/{job.repository}/pulls/{job.number}", self._installation_token(job)
        )
        pull = json.loads(body)
        return (
            pull["state"] == "open"
            and pull["head"]["sha"] == job.head
            and pull["base"]["sha"] == job.base
            and pull["base"]["repo"]["id"] == job.repository_id
        )

    def has_summary(self, job: ScanJob) -> bool:
        token = self._installation_token(job)
        path = f"/repos/{job.repository}/issues/{job.number}/comments"
        for page in range(1, 1001):
            body, more = self._request("GET", f"{path}?per_page=20&page={page}", token)
            for comment in json.loads(body):
                user = comment.get("user") or {}
                if (
                    user.get("type") == "Bot"
                    and user.get("login") == self.credentials.bot_login
                    and (comment.get("body") or "").split("\n", 1)[0] == job.marker
                ):
                    return True
            if not more:
                return False
        raise GitHubError("github_comment_page_limit")

    def find_check_run(self, job: ScanJob) -> int | None:
        """Find this app's Check Run for the exact PR revision."""
        token = self._installation_token(job)
        path = f"/repos/{job.repository}/commits/{job.head}/check-runs"

        for page in range(1, 101):
            query = urlencode(
                {"check_name": "SecLock", "filter": "all", "per_page": 100, "page": page}
            )
            body, more = self._request("GET", f"{path}?{query}", token)
            document = json.loads(body)
            if not isinstance(document, dict) or not isinstance(document.get("check_runs"), list):
                raise GitHubError("github_invalid_check_runs")

            for run in document["check_runs"]:
                if not isinstance(run, dict):
                    raise GitHubError("github_invalid_check_run")
                app = run.get("app") or {}
                if (
                    isinstance(app, dict)
                    and str(app.get("id")) == self.credentials.app_id
                    and run.get("name") == "SecLock"
                    and run.get("head_sha") == job.head
                    and run.get("external_id") == job.check_external_id
                ):
                    run_id = run.get("id")
                    if type(run_id) is not int or run_id <= 0:
                        raise GitHubError("github_invalid_check_run_id")
                    return run_id

            if not more:
                return None

        raise GitHubError("github_check_run_page_limit")

    def create_check_run(self, job: ScanJob, conclusion: str, summary: str) -> None:
        """Publish a completed SecLock check for the PR head commit."""
        titles = {
            "success": "No findings in scanned scope",
            "failure": "Security findings detected",
            "neutral": "Scan skipped or coverage incomplete",
        }
        if conclusion not in titles:
            raise ValueError("Invalid SecLock check conclusion")
        if not summary.strip() or len(summary) > 65535:
            raise ValueError("Check summary must contain 1 to 65535 characters")

        self._request(
            "POST",
            f"/repos/{job.repository}/check-runs",
            self._installation_token(job),
            payload={
                "name": "SecLock",
                "head_sha": job.head,
                "external_id": job.check_external_id,
                "status": "completed",
                "conclusion": conclusion,
                "output": {
                    "title": titles[conclusion],
                    "summary": summary,
                },
            },
            expected=201,
            read=False,
        )

    def fetch_diff(self, job: ScanJob) -> str:
        body, _ = self._request(
            "GET",
            f"/repos/{job.repository}/pulls/{job.number}",
            self._installation_token(job),
            diff=True,
        )
        # GitHub's unified diff is either empty or starts with a git file header.
        if body and not body.startswith(b"diff --git "):
            raise DiffUnavailable
        return body.decode("utf-8", errors="replace")

    def fetch_file(self, job: ScanJob, path: str) -> str | None:
        ref = urlencode({"ref": job.head})
        url = f"/repos/{job.repository}/contents/{quote(path)}?{ref}"
        try:
            body, _ = self._request("GET", url, self._installation_token(job), raw_file=True)
        except GitHubError as error:
            if error.code in {
                "github_http_403",
                "github_http_404",
                "github_http_422",
                "github_file_too_large",
            }:
                return None
            raise
        try:
            encoding = (
                detect_encoding(BytesIO(body).readline)[0] if path.endswith(".py") else "utf-8-sig"
            )
            return body.decode(encoding)
        except (LookupError, SyntaxError, UnicodeError):
            return None

    def post_summary(self, job: ScanJob, payload: dict[str, str]) -> None:
        self._request(
            "POST",
            f"/repos/{job.repository}/issues/{job.number}/comments",
            self._installation_token(job),
            payload=payload,
            expected=201,
            read=False,
        )
