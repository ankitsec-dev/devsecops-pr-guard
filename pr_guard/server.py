import os

import uvicorn


def bind_address() -> tuple[str, int]:
    host = os.environ.get("PR_GUARD_HOST", "127.0.0.1").strip()
    if not host:
        raise ValueError("PR_GUARD_HOST cannot be blank")

    port = os.environ.get("PORT", "8000").strip()
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("PORT must be an integer from 1 to 65535")

    return host, int(port)


def main() -> None:
    host, port = bind_address()
    uvicorn.run("pr_guard.webhook:create_app", factory=True, host=host, port=port)


if __name__ == "__main__":
    main()
