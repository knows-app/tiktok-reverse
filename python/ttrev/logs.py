"""Centralized logging for ttrev.

Provides a single ``ttrev`` root logger with:

* a rotating **file** handler writing structured JSONL to ``logs/ttrev.log``
  (full fidelity: what was sent/received, when, status codes, hosts, etc.),
* a **console** handler writing compact, human-readable lines to stdout,

plus helpers to redact secrets (passwords, tokens, OTPs, ...) before logging
and to record the shape of request/response payloads.

Configuration (environment variables):

* ``TTREV_LOG_LEVEL``      console verbosity (default ``INFO``; ``DEBUG`` for everything).
* ``TTREV_LOG_FILE``       override the log file path (default ``<repo>/logs/ttrev.log``).
* ``TTREV_LOG_DIR``        override the log directory.
* ``TTREV_LOG_JSONL``      ``1`` to write JSONL to the file, ``0`` for a text file (default ``1``).
* ``TTREV_LOG_RAW_BODIES`` ``1`` to log full request/response bodies instead of previews (default ``0``).
* ``TTREV_LOG_MAX_BYTES``  max size before rotation (default 20MB).
* ``TTREV_LOG_BACKUPS``    number of rotated files to keep (default 5).
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

__all__ = [
    "get_logger",
    "log_event",
    "redact",
    "summarize_mapping",
    "preview_body",
    "redact_headers",
    "full_headers",
    "full_body",
    "LOG_DIR",
    "LOG_FILE",
    "now_ms",
]

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

LOG_DIR = Path(os.environ.get("TTREV_LOG_DIR") or (Path(__file__).parent.parent.parent / "logs"))
LOG_FILE = Path(os.environ.get("TTREV_LOG_FILE") or (LOG_DIR / "ttrev.log"))

_CONSOLE_LEVEL = os.environ.get("TTREV_LOG_LEVEL", "INFO").upper()
_FILE_LEVEL = "DEBUG"  # file always captures everything
_FILE_JSONL = os.environ.get("TTREV_LOG_JSONL", "1") != "0"
# The FILE log is the analysis artifact: it always gets full, un-redacted
# bodies and headers. The console is human-facing and redacts by default.
_LOG_RAW_BODIES = os.environ.get("TTREV_LOG_RAW_BODIES", "1") != "0"
_CONSOLE_REDACT = os.environ.get("TTREV_LOG_CONSOLE_REDACT", "1") != "0"
_MAX_BYTES = int(os.environ.get("TTREV_LOG_MAX_BYTES", str(20 * 1024 * 1024)))
_BACKUPS = int(os.environ.get("TTREV_LOG_BACKUPS", "5"))

# Marker attribute: events carry raw header/body values under these field names;
# the console formatter redacts/truncates them, the JSONL formatter keeps them.
_URLIKE_KEYS = ("url", "host", "ip", "proxy")

# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

# Field/header names whose *values* must never be written verbatim.
_SENSITIVE_KEYS = re.compile(
    r"(pass(?:word|wd|code)?|pwd|secret|token|authorization|cookie|session|csrf|"
    r"captcha|recaptcha|verify_ticket|shark_ticket|decision_conf|otp|sms_?code|"
    r"signature|private|argus|gorgon|ladon|ticket|seed|x-tt-token|x-medusa|x-perseus|"
    r"x-helios|x-sdi-token|tt-ticket-guard)",
    re.IGNORECASE,
)


def _mask(value: str, keep: int = 4) -> str:
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}...{value[-2:]}({len(value)}b)"


def redact(name: str, value: Any) -> Any:
    """Redact a value if its field ``name`` looks sensitive."""
    if value is None:
        return None
    if not _SENSITIVE_KEYS.search(name):
        return value
    if isinstance(value, (dict, list)):
        return "<redacted>"
    s = value if isinstance(value, str) else str(value)
    return _mask(s)


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of ``headers`` with sensitive values masked."""
    return {k: redact(k, v) for k, v in headers.items()}


# --------------------------------------------------------------------------- #
# Helpers to log payload shapes without leaking secrets
# --------------------------------------------------------------------------- #

_MAX_FIELD_PREVIEW = 120


def summarize_mapping(data: dict[str, Any] | None, *, max_items: int = 40) -> dict[str, Any]:
    """Summarize a mapping for logging (keys + short value previews, redacted)."""
    if not data:
        return {}
    out: dict[str, Any] = {}
    for i, (k, v) in enumerate(data.items()):
        if i >= max_items:
            out["_more"] = f"+{len(data) - max_items} more keys"
            break
        if _SENSITIVE_KEYS.search(str(k)):
            out[k] = "<redacted>"
            continue
        if isinstance(v, (dict, list)):
            txt = json.dumps(v, ensure_ascii=False, default=str)
        else:
            txt = str(v)
        out[k] = txt if len(txt) <= _MAX_FIELD_PREVIEW else txt[: _MAX_FIELD_PREVIEW] + f"...({len(txt)}b)"
    return out


def preview_body(body: bytes | None, *, limit: int = 2000) -> Any:
    """Return a loggable preview of a raw request/response body."""
    if not body:
        return None
    n = len(body)
    if _LOG_RAW_BODIES:
        try:
            return body.decode("utf-8", errors="replace")
        except Exception:
            return f"<{n}b binary>"
    try:
        txt = body.decode("utf-8")
    except UnicodeDecodeError:
        return f"<{n}b binary>"
    if "=" in txt and "&" in txt and not txt.lstrip().startswith(("{", "[")):
        from urllib.parse import parse_qsl

        pairs = parse_qsl(txt, keep_blank_values=True)
        return {"_form": summarize_mapping(dict(pairs)), "_len": n}
    stripped = txt.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(txt)
            if isinstance(parsed, dict):
                return {"_json": summarize_mapping(parsed), "_len": n}
            if isinstance(parsed, list):
                return {"_json_list": f"{len(parsed)} items", "_len": n}
        except json.JSONDecodeError:
            pass
    cut = txt[:limit]
    return {"_text": cut + (f"...({n}b)" if n > limit else ""), "_len": n}


# --------------------------------------------------------------------------- #
# Full-fidelity helpers (file log keeps everything verbatim)
# --------------------------------------------------------------------------- #


def full_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    """Return headers verbatim (no redaction) for full-fidelity file logging."""
    return dict(headers) if headers else headers


def full_body(body: bytes | None) -> Any:
    """Return the body verbatim for full-fidelity file logging.

    Attempts utf-8 decoding (so JSON/form bodies stay readable); falls back to
    a length-tagged marker only for genuinely binary payloads, which are also
    emitted as base64 so nothing is lost.
    """
    if not body:
        return None
    raw = body
    if raw[:2] == b"\x1f\x8b":  # gzip
        try:
            import gzip

            raw = gzip.decompress(raw)
        except (OSError, EOFError):
            pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        import base64

        return {"_binary_b64": base64.b64encode(raw).decode("ascii"), "_len": len(raw)}


# --------------------------------------------------------------------------- #
# Formatters
# --------------------------------------------------------------------------- #

_RESERVED = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {
    "message",
    "asctime",
    "taskName",
}


class JSONLFormatter(logging.Formatter):
    """One JSON object per line: full structured fidelity for the file log."""

    def format(self, record: logging.LogRecord) -> str:
        obj: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for k, v in record.__dict__.items():
            if k not in _RESERVED and not k.startswith("_"):
                obj[k] = v
        if record.exc_info:
            obj["exc"] = self.formatException(record.exc_info)
        return json.dumps(obj, ensure_ascii=False, default=str)


# Which raw fields the console must redact/truncate (file keeps them full).
_CONSOLE_HEADER_FIELDS = {"headers", "resp_headers", "request_headers"}
_CONSOLE_BODY_FIELDS = {"body", "body_preview", "resp_body", "request_body"}
_CONSOLE_VALUE_LIMIT = 300


def _console_sanitize(key: str, value: Any) -> Any:
    """Redact/truncate a field for the human-facing console."""
    if not _CONSOLE_REDACT:
        return value
    if key in _CONSOLE_HEADER_FIELDS and isinstance(value, dict):
        return redact_headers({str(k): str(v) for k, v in value.items()})
    if key in _CONSOLE_BODY_FIELDS and isinstance(value, str):
        return value if len(value) <= _CONSOLE_VALUE_LIMIT else value[:_CONSOLE_VALUE_LIMIT] + f"...({len(value)}b)"
    if key in _CONSOLE_BODY_FIELDS and isinstance(value, dict):
        return {"_summary": "full body in file log", "_keys": list(value.keys())[:10]}
    return value


class ConsoleFormatter(logging.Formatter):
    """Compact, readable line for stdout: time level event key=val ... msg."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created).strftime("%H:%M:%S.%f")[:-3]
        event = getattr(record, "event", record.name.rsplit(".", 1)[-1])
        extras = {
            k: v
            for k, v in record.__dict__.items()
            if k not in _RESERVED and not k.startswith("_") and k != "event"
        }
        parts = [f"{ts}", f"{record.levelname:<5}", str(event)]
        for k, v in extras.items():
            v = _console_sanitize(k, v)
            if isinstance(v, (dict, list)):
                v = json.dumps(v, ensure_ascii=False, default=str)
            parts.append(f"{k}={v}")
        line = " ".join(parts)
        msg = record.getMessage()
        if msg:
            line += f" | {msg}"
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return line


# --------------------------------------------------------------------------- #
# Logger setup
# --------------------------------------------------------------------------- #

_CONFIGURED = False


def _configure() -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return
    _CONFIGURED = True

    root = logging.getLogger("ttrev")
    root.setLevel(logging.DEBUG)
    root.propagate = False

    if any(getattr(h, "_ttrev_managed", False) for h in root.handlers):
        return

    console = logging.StreamHandler(stream=sys.stdout)
    console.setLevel(getattr(logging, _CONSOLE_LEVEL, logging.INFO))
    console.setFormatter(ConsoleFormatter())
    console._ttrev_managed = True  # type: ignore[attr-defined]
    root.addHandler(console)

    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            LOG_FILE, maxBytes=_MAX_BYTES, backupCount=_BACKUPS, encoding="utf-8"
        )
        fh.setLevel(getattr(logging, _FILE_LEVEL, logging.DEBUG))
        fh.setFormatter(JSONLFormatter() if _FILE_JSONL else ConsoleFormatter())
        fh._ttrev_managed = True  # type: ignore[attr-defined]
        root.addHandler(fh)
    except OSError:
        pass


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the ``ttrev`` namespace (e.g. ``ttrev.http``)."""
    _configure()
    if name == "ttrev" or name.startswith("ttrev."):
        return logging.getLogger(name)
    return logging.getLogger(f"ttrev.{name}")


def log_event(logger: logging.Logger, level: int, event: str, message: str = "", **fields: Any) -> None:
    """Emit a structured event. ``fields`` become top-level attributes.

    ``exc_info`` (if passed) is forwarded to the logging call so the traceback
    is captured; all other fields are attached as ``extra``.
    """
    exc_info = fields.pop("exc_info", None)
    logger.log(level, message, extra={"event": event, **fields}, exc_info=exc_info)


def now_ms() -> int:
    return int(time.time() * 1000)
