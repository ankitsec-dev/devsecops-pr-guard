import json
import logging
from datetime import datetime, timezone

EVENT_FIELDS = (
    "delivery",
    "attempt",
    "retry_in_seconds",
    "reason",
    "outcome",
    "exception_type",
)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, tz=timezone.utc)
        entry = {
            "timestamp": timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "event": getattr(record, "event", "unclassified"),
        }
        for field in EVENT_FIELDS:
            value = getattr(record, field, None)
            if isinstance(value, (str, int, float, bool)):
                entry[field] = value
        return json.dumps(entry, separators=(",", ":"), allow_nan=False)
