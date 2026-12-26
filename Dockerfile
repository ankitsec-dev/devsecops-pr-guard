FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PR_GUARD_HOST=0.0.0.0 \
    PORT=8000 \
    PR_GUARD_DB=/data/pr-guard.sqlite3

RUN groupadd --gid 10001 guard \
    && useradd --uid 10001 --gid guard --no-create-home guard \
    && mkdir -p /data \
    && chown guard:guard /data

WORKDIR /app

COPY pyproject.toml ./
COPY pr_guard/ ./pr_guard/

RUN python -m pip install --no-cache-dir .

USER guard

EXPOSE 8000

CMD ["python", "-m", "pr_guard.server"]