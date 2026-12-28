"""CLI entrypoint for `ttrev-server`."""

from __future__ import annotations

import logging
import os

import uvicorn

from .logs import LOG_FILE, get_logger
from .server import build_app_from_env


def main() -> None:
    host = os.environ.get("TTREV_BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("TTREV_BIND_PORT", "8787"))
    log_level = os.environ.get("TTREV_LOG_LEVEL", "info")
    get_logger("ttrev.server").log(
        logging.INFO,
        "ttrev-server starting; structured logs -> %s",
        LOG_FILE,
        extra={"event": "server.start", "log_file": str(LOG_FILE), "host": host, "port": port},
    )
    uvicorn.run(build_app_from_env(), host=host, port=port, log_level=log_level)


if __name__ == "__main__":
    main()
