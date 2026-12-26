import json
import re
import time
from dataclasses import dataclass
from itertools import islice

import requests

OSV_API = "https://api.osv.dev/v1"
ADVISORY_ID = re.compile(r"[A-Za-z][A-Za-z0-9-]{2,79}")
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
BATCH_SIZE = 100
MAX_ALIAS_LOOKUPS = 25
RESPONSE_LIMIT = 2 * 1024 * 1024


class OsvError(Exception):
    """OSV did not return usable results."""


@dataclass(frozen=True, order=True)
class Package:
    ecosystem: str
    name: str
    version: str


class OsvClient:
    def __init__(self, session: requests.Session):
        self.session = session

    def _json(self, method: str, path: str, deadline: float, payload: dict | None = None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OsvError
        try:
            with self.session.request(
                method, OSV_API + path, json=payload, timeout=(min(3, remaining), min(12, remaining)),
                stream=True, allow_redirects=False,
            ) as response:
                if response.status_code != 200:
                    raise OsvError
                body = bytearray()
                for chunk in response.iter_content(chunk_size=16384):
                    if len(body) + len(chunk) > RESPONSE_LIMIT or time.monotonic() > deadline:
                        raise OsvError
                    body.extend(chunk)
                document = json.loads(body)
                if not isinstance(document, dict):
                    raise OsvError
                return document
        except (requests.RequestException, ValueError, RecursionError):
            raise OsvError from None

    def query(self, packages: list[Package]) -> tuple[dict[str, set[Package]], bool]:
        deadline = time.monotonic() + 35
        matches: dict[str, set[Package]] = {}
        incomplete = False
        for start in range(0, len(packages), BATCH_SIZE):
            pending = [(package, None) for package in packages[start:start + BATCH_SIZE]]
            for _ in range(5):
                if not pending:
                    break
                queries = []
                for package, token in pending:
                    query = {"package": {"ecosystem": package.ecosystem, "name": package.name},
                             "version": package.version}
                    if token is not None:
                        query["page_token"] = token
                    queries.append(query)
                try:
                    results = self._json("POST", "/querybatch", deadline, {"queries": queries})["results"]
                    if not isinstance(results, list) or len(results) != len(pending):
                        raise OsvError
                    following = []
                    for (package, _), result in zip(pending, results):
                        for vuln in result.get("vulns", []):
                            identifier = vuln["id"]
                            if not ADVISORY_ID.fullmatch(identifier):
                                incomplete = True
                                continue
                            matches.setdefault(identifier, set()).add(package)
                        token = result.get("next_page_token")
                        if isinstance(token, str) and 0 < len(token) <= 4096:
                            following.append((package, token))
                        elif token:
                            incomplete = True
                    pending = following
                except (OsvError, KeyError, TypeError, AttributeError):
                    return matches, True
            incomplete |= bool(pending)
        return matches, incomplete

    def resolve_cves(self, matches: dict[str, set[Package]]) -> tuple[dict[str, set[Package]], bool]:
        deadline = time.monotonic() + 12
        findings = {key: set(value) for key, value in matches.items() if CVE_ID.fullmatch(key)}
        other = (key for key in sorted(matches) if not CVE_ID.fullmatch(key))
        incomplete = False
        for identifier in islice(other, MAX_ALIAS_LOOKUPS):
            try:
                record = self._json("GET", f"/vulns/{identifier}", deadline)
                aliases = record.get("aliases", [])
                if not isinstance(aliases, list):
                    raise OsvError
                if record.get("withdrawn"):
                    continue
                cves = [value for value in aliases if isinstance(value, str) and CVE_ID.fullmatch(value)]
            except OsvError:
                incomplete = True
                cves = []
            for key in cves or [identifier]:
                findings.setdefault(key, set()).update(matches[identifier])
        for identifier in other:
            findings[identifier] = matches[identifier]
            incomplete = True
        return findings, incomplete
