"""OTP retrieval helpers for email/mobile signup flows.

Aliases and single-inbox setups are supported via a generic IMAP reader (stdlib
only) or a fully custom callable. The signup flow only needs a callable that,
given the target email (and optionally a "since" timestamp), returns the latest
verification code received for it.

Example (Gmail with an app password, aliases +123@ / %s@ all in one inbox)::

    from ttrev.identity.otp import ImapOtpReader

    reader = ImapOtpReader(
        host="imap.gmail.com",
        username="me@gmail.com",
        password="app-password",
        sender_contains="tiktok",
    )
    code = reader.wait(timeout=180)      # latest 4-6 digit code

Or scrape the newest matching message for a specific alias::

    code = reader.wait_for(email="me+alias1@gmail.com", timeout=180)
"""

from __future__ import annotations

import email
import imaplib
import logging
import re
import time
from collections.abc import Callable
from email.header import decode_header
from email.message import Message
from typing import Any

from ..logs import get_logger, log_event

_LOG = get_logger("ttrev.otp")

# TikTok verification codes are typically 4-8 digits. Match a standalone run.
_CODE_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")


def _decode(value: str | None) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for chunk, enc in decode_header(value):
        parts.append(chunk.decode(enc or "utf-8", errors="replace") if isinstance(chunk, bytes) else chunk)
    return "".join(parts)


def _message_text(msg: Message) -> str:
    """Return the concatenated text/plain + text/html body of a message."""
    out: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in {"text/plain", "text/html"}:
                try:
                    payload = part.get_payload(decode=True) or b""
                    out.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
                except Exception:  # noqa: BLE001
                    continue
    else:
        try:
            payload = msg.get_payload(decode=True) or b""
            out.append(payload.decode(msg.get_content_charset() or "utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            out.append(str(msg.get_payload()))
    return "\n".join(out)


def extract_code(text: str) -> str | None:
    """Extract the most likely verification code from ``text``.

    Order of preference:
    1. A 4-8 digit run immediately following words like "code"/"verification"/"pin".
    2. A standalone 6-digit run (TikTok codes are 6 digits; this avoids matching
       7-digit tracking/message ids seen in HTML bodies).
    3. Any standalone 4-8 digit run.
    """
    for m in re.finditer(r"(?:code|verification|pin|otp)[^\d]{0,20}(\d{4,8})(?!\d)", text, re.IGNORECASE):
        return m.group(1)
    m = re.search(r"(?<!\d)(\d{6})(?!\d)", text)
    if m:
        return m.group(1)
    m = _CODE_RE.search(text)
    return m.group(1) if m else None


class ImapOtpReader:
    """Poll an IMAP inbox for a verification code.

    Designed for alias-based setups where all aliases land in one mailbox.
    """

    def __init__(
        self,
        *,
        host: str,
        username: str,
        password: str,
        port: int = 993,
        folder: str = "INBOX",
        sender_contains: str | None = "tiktok",
        subject_contains: str | None = None,
        use_ssl: bool = True,
        poll_interval: float = 3.0,
        mark_seen: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.folder = folder
        self.sender_contains = sender_contains
        self.subject_contains = subject_contains
        self.use_ssl = use_ssl
        self.poll_interval = poll_interval
        self.mark_seen = mark_seen

    def _connect(self) -> imaplib.IMAP4:
        conn = imaplib.IMAP4_SSL(self.host, self.port) if self.use_ssl else imaplib.IMAP4(self.host, self.port)
        conn.login(self.username, self.password)
        conn.select(self.folder)
        return conn

    def _latest_code(self, conn: imaplib.IMAP4, email_addr: str | None) -> str | None:
        # Search a broad set: unread first, but when a specific alias is requested
        # we must also consider messages already marked \Seen (e.g. by a previous
        # fetch or the mail client). We never rely solely on \Seen.
        if self.mark_seen or email_addr:
            criteria = "(ALL)"
        else:
            criteria = "(UNSEEN)"
        typ, data = conn.search(None, criteria)
        if typ != "OK" or not data or not data[0]:
            return None
        ids = data[0].split()
        # Newest first. Scan a wider tail when looking for a specific alias.
        window = 60 if email_addr else 30
        for msg_id in reversed(ids[-window:]):
            # BODY.PEEK[] avoids marking the message \Seen as a side effect of
            # inspection, so a failed/partial poll never consumes the email.
            typ, msg_data = conn.fetch(msg_id, "(BODY.PEEK[])")
            if typ != "OK" or not msg_data:
                continue
            # Fetch normally returns [(b'...', b'raw')]. Some servers / malformed
            # messages can return a bare int or a non-tuple literal; guard against
            # those so one bad message does not abort the poll.
            entry = msg_data[0]
            if not isinstance(entry, tuple) or len(entry) < 2 or not isinstance(entry[1], (bytes, bytearray)):
                continue
            msg = email.message_from_bytes(entry[1])
            frm = _decode(msg.get("From")).lower()
            subj = _decode(msg.get("Subject"))
            to = (_decode(msg.get("To")) + " " + _decode(msg.get("Delivered-To"))).lower()
            if self.sender_contains and self.sender_contains.lower() not in frm:
                continue
            if self.subject_contains and self.subject_contains.lower() not in subj.lower():
                continue
            if email_addr and email_addr.lower() not in to:
                continue
            body = _message_text(msg) + "\n" + subj
            # Subject is the cleanest source ("612553 is your TikTok code");
            # the HTML body contains tracking ids that can hijack the match.
            code = extract_code(subj) or extract_code(body)
            if code:
                log_event(
                    _LOG,
                    logging.INFO,
                    "otp.found",
                    f"recovered OTP {code[:1]}*** from IMAP ({email_addr or 'any'})",
                    sender=frm,
                    subject=subj[:80],
                    code_len=len(code),
                    msg_id=msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id),
                )
                if not self.mark_seen:
                    conn.store(msg_id, "+FLAGS", "\\Seen")
                return code
        return None

    def wait(self, *, email_addr: str | None = None, timeout: float = 180.0) -> str | None:
        """Block until a matching code appears in the inbox (or timeout)."""
        log_event(
            _LOG,
            logging.INFO,
            "otp.wait",
            f"polling IMAP {self.host} for code (timeout {timeout:.0f}s)",
            folder=self.folder,
            sender=self.sender_contains,
            email=email_addr,
        )
        deadline = time.time() + timeout
        conn = self._connect()
        try:
            while time.time() < deadline:
                code = self._latest_code(conn, email_addr)
                if code:
                    return code
                time.sleep(self.poll_interval)
                try:
                    conn.noop()
                except imaplib.IMAP4.error:
                    conn = self._connect()
        finally:
            try:
                conn.logout()
            except Exception:  # noqa: BLE001
                pass
        log_event(_LOG, logging.WARNING, "otp.timeout", f"no code after {timeout:.0f}s")
        return None


class CallableOtpReader:
    """Adapter to plug any custom OTP source (temp-mail API, webhook, file…)."""

    def __init__(self, fn: Callable[..., str | None]) -> None:
        self._fn = fn

    def wait(self, *, email_addr: str | None = None, timeout: float = 180.0) -> str | None:
        try:
            return self._fn(email_addr=email_addr, timeout=timeout)
        except TypeError:
            return self._fn(email_addr)


def build_otp_reader_from_env() -> Any | None:
    """Build an OTP reader from ``TTREV_IMAP_*`` environment variables, if set."""
    import os

    host = os.environ.get("TTREV_IMAP_HOST")
    user = os.environ.get("TTREV_IMAP_USER")
    pw = os.environ.get("TTREV_IMAP_PASSWORD")
    if not (host and user and pw):
        return None
    return ImapOtpReader(
        host=host,
        username=user,
        password=pw,
        port=int(os.environ.get("TTREV_IMAP_PORT", "993")),
        folder=os.environ.get("TTREV_IMAP_FOLDER", "INBOX"),
        sender_contains=os.environ.get("TTREV_IMAP_SENDER", "tiktok"),
        subject_contains=os.environ.get("TTREV_IMAP_SUBJECT") or None,
        mark_seen=os.environ.get("TTREV_IMAP_MARK_SEEN", "0") == "1",
    )
