# PR Security Guard

PR Security Guard accepts GitHub App pull request webhooks and posts advisory findings as a conversation comment. It detects likely secrets in added lines, checks changed dependency files against OSV.dev, and inspects Python syntax for risky calls.

## Delivery flow

1. `POST /webhooks/github` verifies GitHub's HMAC-SHA256 signature against the raw request bytes before decoding JSON. It handles `opened`, `reopened`, `synchronize`, `ready_for_review`, and base changes reported by `edited`. Valid deliveries for other events and actions receive `204`.
2. The webhook stores minimal job metadata in a SQLite transaction and returns `202` after commit, including for duplicate delivery IDs. Database operations run off the ASGI event loop. The endpoint returns `503` if it cannot persist an accepted event. Request authentication and delivery handling follow [GitHub's webhook guidance](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks).
3. The worker obtains a repository-scoped GitHub App installation token and fetches the PR diff. It checks the PR's base and head before scanning and again before posting. For changed files that need full context, it reads the file at the PR head SHA. It processes all input as data without executing PR code or installing PR dependencies. [GitHub App tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) · [PR diff API](https://docs.github.com/en/rest/pulls/pulls#get-a-pull-request) · [Repository contents API](https://docs.github.com/en/rest/repos/contents#get-repository-content)
4. The worker builds a `{"body": "..."}` payload and posts it via the issue comments API. Before posting, the worker checks for a comment from the configured App bot with the same base and head marker. This also lets the worker recover after a successful post whose response was lost. [Create an issue comment](https://docs.github.com/en/rest/issues/comments#create-an-issue-comment)

| Module | Responsibility |
| --- | --- |
| `webhook.py` | Async HTTP intake, signature verification and event filtering |
| `queue.py` | Durable enqueue, delivery deduplication, worker coordination and retries |
| `scanners/secrets.py` | Matches AWS keys, provider tokens and private key headers. Uses Shannon entropy for contextual AWS secrets, passwords and generic tokens. |
| `scanners/dependencies.py` | Extracts exact versions from changed manifests and lockfiles |
| `scanners/osv.py` | Batches version queries, follows OSV pagination, and resolves advisory IDs to CVE aliases when available |
| `scanners/sast.py` | Parses Python with `ast` and flags `eval()`, `exec()`, and subprocess calls using literal `shell=True` when the call intersects added lines |
| `service.py` | Scanner orchestration and Markdown payload rendering |
| `github.py` | GitHub App authentication, diff retrieval and comment API |
| `worker.py` | Job execution, backoff and operator commands |

Each scanner implements `scan(diff: str) -> ScanResult`. Register replacements or additions in the worker's scanner tuple. Results contain rule labels, validated advisory IDs, counts, and coverage notes. The service keeps source lines, secret values, and filenames out of GitHub comments, queue storage and application logs.

## Setup

1. Use Python 3.11 or later. From this directory, run `python -m pip install -e .` in a virtual environment.
2. Create a GitHub App with **Pull requests: Read and write** and **Contents: Read-only**, subscribe to **Pull request** events, and install the App on the repositories to scan. Approve the changed permissions for existing installations when upgrading from 0.1. Configure a high-entropy webhook secret and the HTTPS URL ending in `/webhooks/github`. Generate a private key for the worker.
3. Configure the processes with these environment variables. The database's parent directory must already exist.

| Variable | Process | Value |
| --- | --- | --- |
| `PR_GUARD_DB` | Both | Same absolute path on local persistent storage. The default is `pr-guard.sqlite3` in the working directory. |
| `GITHUB_WEBHOOK_SECRET` | Webhook | The value configured on the GitHub App webhook |
| `GITHUB_APP_ID` | Worker | The App's numeric ID |
| `GITHUB_APP_BOT_LOGIN` | Worker | The exact App bot login, for example `pr-security-guard[bot]` |
| `GITHUB_APP_PRIVATE_KEY_FILE` | Worker | Path to the App's PEM private key, readable by the worker |

Run the processes under a supervisor on the same host. Terminate TLS at the reverse proxy and forward the request body unchanged. The commands bind the webhook to loopback for a proxy on that host.

```sh
python -m uvicorn pr_guard.webhook:create_app --factory --host 127.0.0.1 --port 8000
python -m pr_guard.worker
```

To verify a deployment, open a test PR with a changed dependency manifest containing exact pins. Check for HTTP `202` in the App's webhook delivery history and a **PR Security Guard** comment on the PR. Redeliver the same webhook and confirm that the comment count stays the same.

## Operations and coverage

- Monitor both processes, persistent disk usage and job failures. Use `python -m pr_guard.worker status` for counts by state. After resolving a terminal failure, use `python -m pr_guard.worker retry <delivery-uuid>`.
- Transport failures, rate limits and selected transient HTTP errors are retried up to six total attempts with backoff. For a delivery that failed before queueing, redeliver it in GitHub. GitHub does not automatically redeliver failed webhooks. [GitHub failed-delivery handling](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries)
- Use one managed worker and one local SQLite queue per deployment. The worker holds an exclusive lock while running. Plan backups, queue retention and disk alerting. The queue record deduplicates delivery IDs for as long as it is kept.
- The live PR diff and the comment API are separate GitHub requests. A concurrent PR update can race the last revision check, and an ambiguous write can duplicate a comment if GitHub has not made it visible on retry. Each comment identifies the base and head used by the worker.
- Dependency coverage includes exact Python versions in `requirements*.txt`, PEP 621 `pyproject.toml`, `Pipfile.lock`, `poetry.lock` and `uv.lock`. It also includes npm `package.json`, npm lockfiles, and `Cargo.lock` entries from crates.io. Lockfile checks include recorded transitive versions. Unresolved version ranges and unsupported formats are reported as coverage gaps.
- The worker sends ecosystem, package name, and exact version to OSV.dev over HTTPS. These coordinates may include internal package names. Allow worker egress to `api.osv.dev` and consider this disclosure before scanning private dependency manifests. An OSV outage produces an incomplete-coverage note in the comment. [OSV batch queries](https://google.github.io/osv.dev/post-v1-querybatch/) · [OSV advisory records](https://google.github.io/osv.dev/get-v1-vulns/)
- Webhook requests and PR diffs are capped at 2 MiB. Full file reads are capped at 1 MiB. The dependency and Python scans each inspect up to 30 affected files, and OSV scans up to 500 package versions. The report shows up to 20 advisory IDs and notes when lookups or CVE alias resolution are incomplete.
- Secret findings are heuristic and credential validity is never checked. Python rules recognize ordinary import aliases with file-level resolution and have no data-flow analysis. Inaccessible fork files and unparseable files are reported as gaps.

## Local tests

```sh
python -m pip install -e ".[test]"
python -m unittest discover -s tests -v
```

The tests exercise the ASGI endpoint with signed synthetic deliveries, a real temporary SQLite queue, and mocked GitHub and OSV responses. No GitHub credentials are needed.
