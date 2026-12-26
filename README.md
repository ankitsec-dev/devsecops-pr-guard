# SecLock

[![SecLock CI](https://github.com/ankitsec-dev/devsecops-pr-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ankitsec-dev/devsecops-pr-guard/actions/workflows/ci.yml)

SecLock is a Python GitHub App that reviews pull request changes for exposed credentials, vulnerable dependencies and risky Python calls. It publishes a Markdown comment for reviewers and a GitHub Check Run on the head commit. Both reports identify the head and base revisions so reviewers can tell which changes were scanned.

## Live examples

| Pull request | Fixture | Observed result |
| --- | --- | --- |
| [PR #1 — intentional findings](https://github.com/ankitsec-dev/plagiarism-detector/pull/1) | Synthetic token, pinned dependency and Python calls | [Failed check](https://github.com/ankitsec-dev/plagiarism-detector/pull/1/checks?check_run_id=160665135717) on `b5b1d9a`. The report counted the token without printing it, listed two CVEs and flagged both `eval()` and `exec()`. |
| [PR #2 — clean change](https://github.com/ankitsec-dev/plagiarism-detector/pull/2) | Three-line Python function with no dependency changes | [Successful check](https://github.com/ankitsec-dev/plagiarism-detector/pull/2/checks) on `463f9b2` and a matching comment. No findings in the scanned scope. |

Redelivering PR #2's opening webhook returned `202` with `{"status":"duplicate"}`. The PR still showed one bot report and one Check Run. A title-only edit returned `204`.

### Flagged pull request

![SecLock Check Run for PR #1 showing one potential high-entropy token, two CVEs, and one call each to eval() and exec()](docs/screenshots/seclock-findings.png)

## How a scan works

```mermaid
flowchart TD
    GH[GitHub App] -->|Signed PR webhook| T[ngrok HTTPS tunnel]
    T -->|127.0.0.1:8001| W[ASGI webhook]
    W -->|Commit job metadata| Q[(SQLite on /data)]
    Q -->|Next ready job| R[Python worker]
    R -->|Record outcome or schedule retry| Q
    R -->|Fetch diff and files at head SHA| API[GitHub REST API]
    R --> S[Secret detection]
    R --> D[Dependency triage]
    R --> A[Python AST checks]
    D -->|Package coordinates| O[OSV.dev]
    R -->|PR comment and Check Run| API
```

1. **Receive.** The server checks the raw request signature, filters PR actions and commits the job to SQLite before returning `202`. The worker runs independently of the HTTP request.
2. **Check the revision.** The worker uses a repository-scoped installation token to confirm the PR is open and the base and head still match. It looks for existing reports before fetching the diff.
3. **Scan.** The worker reads changed files at the head SHA when it needs more context. It parses PR data without executing submitted code or installing submitted dependencies.
4. **Publish.** The worker checks the revision again before publishing. It uses a bot-authored comment marker and a separate Check Run identifier to recover missing reports on retry.

## How to read a result

| Check Run conclusion | Decision |
| --- | --- |
| `failure` | At least one scanner reported a finding, even if another scanner had incomplete coverage. |
| `neutral` | No findings were reported, but the diff was unavailable, results were empty or a scanner supplied a coverage note. |
| `success` | Scanners returned results with no findings or coverage notes. |

A successful result applies to the scanned changes. A Python-only PR can pass without a dependency lookup. The project publishes advisory results. Merge enforcement depends on the repository's rules.

## Scanner coverage

| Scanner | What it checks | Limits |
| --- | --- | --- |
| [Secret detection](pr_guard/scanners/secrets.py) | Added lines containing provider token patterns, AWS credentials, private key headers and high-entropy assignments | Heuristic detection. It does not test whether credentials are active. |
| [Dependency triage](pr_guard/scanners/dependencies.py) | Exact versions in changed manifests and lockfiles, including recorded transitive dependencies. The [OSV client](pr_guard/scanners/osv.py) batches queries, follows pagination and resolves CVE aliases. | Unsupported formats, unresolved ranges and incomplete lookups can leave coverage gaps. |
| [Python SAST](pr_guard/scanners/sast.py) | AST calls intersecting added lines, including `eval()`, `exec()` and selected subprocess calls with literal `shell=True` | Handles common import aliases. No data-flow analysis. Unreadable or unparseable files produce coverage notes. |

Supported inputs include exact pins in `requirements*.txt` and PEP 621 `pyproject.toml`, plus `Pipfile.lock`, `poetry.lock`, `uv.lock`, `package.json`, `package-lock.json`, `npm-shrinkwrap.json` and crates.io entries in `Cargo.lock`.

## Run locally with Docker Compose

The verified setup uses Windows PowerShell, Docker Desktop with Linux containers, Docker Compose and ngrok. Keep Docker and the tunnel running to receive live events. The example deployment runs on one host.

### 1. Clone the repository and start the tunnel

```powershell
git clone https://github.com/ankitsec-dev/devsecops-pr-guard.git
Set-Location .\devsecops-pr-guard
Copy-Item .\.env.example .\.env
ngrok http 127.0.0.1:8001
```

Leave ngrok open. Use its HTTPS forwarding address for the GitHub App URL, ending in `/webhooks/github`. If the address changes, update the App configuration.

### 2. Configure a GitHub App

Create your own [GitHub App](https://github.com/settings/apps/new), enable webhooks, set a random webhook secret and subscribe to **Pull request** events. Install the App on a test repository. Approve any pending permission changes on an existing installation.

| Repository permission | Access | Purpose |
| --- | --- | --- |
| Contents | Read-only | Read changed source files at the PR head SHA |
| Pull requests | Read and write | Read PR state and diffs, list and publish conversation comments |
| Checks | Read and write | Look up and publish [GitHub Check Runs](https://docs.github.com/en/rest/checks/runs#create-a-check-run) |

Generate an App private key. Store the PEM outside the checkout. In a second PowerShell window, open the project folder and edit the local `.env` file. Keep real credentials out of `.env.example`.

| Setting | Used by | Value |
| --- | --- | --- |
| `GITHUB_WEBHOOK_SECRET` | Webhook | Same secret as the App webhook |
| `GITHUB_APP_ID` | Worker | Numeric App ID |
| `GITHUB_APP_BOT_LOGIN` | Worker | Exact bot login for your App, such as `seclock[bot]` |
| `GITHUB_APP_PRIVATE_KEY_FILE` | Worker | Absolute path to the PEM on the host. On Windows use forward slashes, e.g. `D:/keys/app.pem`. |
| `GITHUB_APP_PRIVATE_KEY` | Worker | Leave blank for the supplied Compose setup. Direct worker launches also accept inline PEM with actual or escaped newlines. |

### 3. Start both services

In the second PowerShell window, from the project root:

```powershell
docker compose config --quiet
docker compose up -d --build --wait --wait-timeout 120
docker compose ps
docker compose logs --tail 5 worker
curl.exe -i http://127.0.0.1:8001/healthz
```

Look for `worker_ready` and HTTP `200` with `{"status":"ok"}`. The health endpoint checks webhook responsiveness only. The worker needs a separate log and queue check.

Compose maps host `127.0.0.1:8001` to container port `8000`. Both services mount the same named volume at `/data` and use `/data/pr-guard.sqlite3`. Only the worker mounts the PEM, read-only. The image runs as a non-root user.

### 4. Verify a delivery

Open a test PR with a small Python change. Check the App's delivery history for `202`, then compare the bot comment and Check Run with the PR head SHA. Use synthetic fixtures for any intentional findings.

```powershell
docker compose logs --tail 30 webhook worker
docker compose exec -T worker python -m pr_guard.worker status
```

After a successful scan, expect `scan_finished` with outcome `posted`. To check deduplication, redeliver the same event and verify that the report count stays unchanged.

## Python development and CI

Use Python 3.11 or later. From the project root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m ruff format --check pr_guard tests
.\.venv\Scripts\python.exe -m ruff check pr_guard tests
.\.venv\Scripts\python.exe -m pytest -q
```

The tests use synthetic signed deliveries, temporary SQLite databases and mocked external services. They require no live GitHub credentials. [SecLock CI](.github/workflows/ci.yml) checks Python 3.11 and 3.14 on pushes and pull requests, builds the image and runs the worker's queue status command with networking disabled.

For a Windows launch without Docker, install ngrok and make the virtual environment active in PowerShell, then run:

```powershell
.\.venv\Scripts\Activate.ps1
.\start-seclock.ps1
```

The script loads local settings and starts the server, worker and ngrok. The default local port is `8000`. Use one launch method at a time. The native queue defaults to `pr-guard.sqlite3` in the working directory. Set `PR_GUARD_DB` to the same absolute path for both native processes if overriding it.

## Security and operational limits

- **Webhook authenticity:** SecLock verifies HMAC-SHA256 over the original body before decoding JSON. It limits request bodies and diffs to 2 MiB. A signature mismatch returns `401`. A queue write failure returns `503`. See [GitHub webhook best practices](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks).
- **Replay and retries:** SQLite tracks delivery IDs while their records are retained. For a failed delivery before enqueue, use [GitHub redelivery](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries). For a failed queued job, fix the cause, then run `docker compose exec -T worker python -m pr_guard.worker retry <delivery-uuid>`, replacing the placeholder with the delivery UUID.
- **Partial publishing:** A retry checks the bot comment and Check Run independently. If only one exists, the worker rescans to publish the missing report. Advisory data may change between attempts. A PR update or a delayed GitHub write can still race the final lookup.
- **Data exposure:** Reports use finding labels and counts rather than matched source lines or secret values. Application logs use selected JSON fields. OSV receives ecosystem, package name and exact version, which may reveal private package names. Review this disclosure before enabling private dependency scans. [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/)
- **Resource limits:** Full file reads are capped at 1 MiB. Dependency and Python scans each inspect up to 30 affected files. OSV lookup covers up to 500 package versions and the report displays up to 20 advisory IDs.
- **Availability:** One worker holds the SQLite worker lock. Recreating both containers preserved the queue in the local smoke test. Monitor disk use, back up the volume and avoid deleting it during routine restarts. The laptop and public tunnel must stay online for live deliveries.

## Roadmap

- Deploy the webhook and worker on an always-on host with HTTPS, persistent storage and managed secrets.
- Verify the neutral conclusion on a live PR with incomplete scan coverage.
- Add line-level annotations for actionable findings without exposing matched credentials.
