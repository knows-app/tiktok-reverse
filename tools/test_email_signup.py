#!/usr/bin/env python3
"""End-to-end email-signup test for TikTok account creation.

Flow: device_register -> start_email_signup -> read OTP -> submit_otp ->
complete_email_signup -> (optional) register_username -> save.

Every HTTP request/response, header and body is captured in the structured log
(``logs/ttrev.log``) so you can see exactly where TikTok accepts or rejects.

Examples
--------
Gmail app password (aliases all land in one inbox)::

    TTREV_IMAP_HOST=imap.gmail.com TTREV_IMAP_USER=me@gmail.com \
    TTREV_IMAP_PASSWORD=app-pass \
    python tools/test_email_signup.py --email me+alias1@gmail.com --proxy socks5://...

Custom OTP source (temp-mail, etc.): pass ``--otp-cmd`` that prints the code,
or call this module's ``run(...)`` with an ``otp_reader`` object.

Without a configured OTP source it only runs the ``send_code`` step, so you can
verify the endpoint is reachable before wiring email access.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))

from ttrev import random_account  # noqa: E402
from ttrev.client import MobileClient  # noqa: E402
from ttrev.identity.accounts import AccountAuth  # noqa: E402
from ttrev.identity.otp import ImapOtpReader, build_otp_reader_from_env  # noqa: E402
from ttrev.identity.registrar import DeviceRegistrar  # noqa: E402
from ttrev.logs import LOG_FILE, get_logger, log_event  # noqa: E402

_LOG = get_logger("ttrev.test_signup")


def _save_account(account, out_dir: Path, email: str, password: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{account.account_id}.json"
    payload = {
        "email": email,
        "password": password,
        "account": account.model_dump(mode="json") if hasattr(account, "model_dump") else account.public_view(),
    }
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path


def run(
    *,
    email: str,
    password: str,
    country: str = "US",
    build_id: str | None = None,
    proxy: str | None = None,
    otp_reader=None,
    otp_timeout: float = 180.0,
    solve_captchas: bool = True,
    register_username: bool = False,
    out_dir: Path | None = None,
) -> dict:
    acct_kwargs = {"country": country, "proxy": proxy, "allow_unregistered": True}
    if build_id:
        acct_kwargs["build_id"] = build_id
    account = random_account(**acct_kwargs)

    resolver = None
    if solve_captchas:
        from ttrev.identity.solver import CaptchaEngine

        resolver = CaptchaEngine(channel=account.device.channel, proxy=proxy)

    result: dict = {"email": email, "steps": [], "log_file": str(LOG_FILE)}

    with MobileClient(account, resolver=resolver) as client:
        # 1) device_register
        reg = DeviceRegistrar(client)
        ids = reg.register()
        result["device_id"] = ids.device_id
        result["install_id"] = ids.install_id
        result["steps"].append({"step": "device_register", "ok": True, "device_id": ids.device_id})

        auth = AccountAuth(client)

        # 2) start email signup (check_email_registered + send_code)
        try:
            state = auth.start_email_signup(email, password=password)
            result["steps"].append({"step": "send_code", "ok": True, "state": state})
        except Exception as exc:  # noqa: BLE001
            result["steps"].append({"step": "send_code", "ok": False, "error": f"{type(exc).__name__}: {exc}"})
            result["ok"] = False
            log_event(_LOG, 40, "test.send_code.fail", f"send_code failed: {exc}", exc_info=True)
            return result

        # 3) read OTP
        if otp_reader is None:
            otp_reader = build_otp_reader_from_env()
        if otp_reader is None:
            result["steps"].append({"step": "read_otp", "ok": False, "error": "no OTP reader configured"})
            result["ok"] = False
            log_event(_LOG, 30, "test.otp.none", "no OTP reader; stopping after send_code")
            return result

        code = otp_reader.wait(email_addr=email, timeout=otp_timeout)
        result["steps"].append({"step": "read_otp", "ok": bool(code), "code_received": bool(code)})
        if not code:
            result["ok"] = False
            return result

        # 4) submit OTP
        try:
            auth.submit_otp(code)
            result["steps"].append({"step": "submit_otp", "ok": True})
        except Exception as exc:  # noqa: BLE001
            result["steps"].append({"step": "submit_otp", "ok": False, "error": f"{type(exc).__name__}: {exc}"})
            result["ok"] = False
            log_event(_LOG, 40, "test.submit_otp.fail", f"submit_otp failed: {exc}", exc_info=True)
            return result

        # 5) complete email signup
        try:
            final = auth.complete_email_signup(password=password)
            result["steps"].append({"step": "complete_signup", "ok": True, "state": final})
        except Exception as exc:  # noqa: BLE001
            result["steps"].append({"step": "complete_signup", "ok": False, "error": f"{type(exc).__name__}: {exc}"})
            result["ok"] = False
            log_event(_LOG, 40, "test.complete.fail", f"complete_email_signup failed: {exc}", exc_info=True)
            return result

        # 6) optional username
        if register_username:
            try:
                username = email.split("@")[0]
                auth.register_username(username, password, birthday="1999-05-14")
                result["steps"].append({"step": "register_username", "ok": True, "username": username})
            except Exception as exc:  # noqa: BLE001
                result["steps"].append(
                    {"step": "register_username", "ok": False, "error": f"{type(exc).__name__}: {exc}"}
                )

        client.sync_cookies()
        result["ok"] = True
        result["status"] = client.account.status
        if out_dir is not None:
            path = _save_account(client.account, out_dir, email, password)
            result["saved_to"] = str(path)
            log_event(_LOG, 20, "test.saved", f"account saved to {path}", path=str(path))

    log_event(_LOG, 20, "test.done", f"signup {'OK' if result.get('ok') else 'FAILED'}", ok=result.get("ok"))
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="TikTok email-signup end-to-end test")
    ap.add_argument("--email", required=True)
    ap.add_argument("--password", default=None, help="defaults to a random strong password")
    ap.add_argument("--country", default=os.environ.get("TTREV_COUNTRY", "US"))
    ap.add_argument("--build-id", default=None)
    ap.add_argument("--proxy", default=os.environ.get("TTREV_PROXY") or None)
    ap.add_argument("--otp-timeout", type=float, default=180.0)
    ap.add_argument("--no-captcha", action="store_true", help="disable local captcha solver")
    ap.add_argument("--register-username", action="store_true")
    ap.add_argument("--out-dir", default="builds/accounts")
    args = ap.parse_args()

    password = args.password
    if not password:
        from ttrev.provisioner import generate_credentials

        _, password = generate_credentials()

    print(f"email={args.email} country={args.country} proxy={args.proxy or '-'} log={LOG_FILE}")
    res = run(
        email=args.email,
        password=password,
        country=args.country,
        build_id=args.build_id,
        proxy=args.proxy,
        otp_timeout=args.otp_timeout,
        solve_captchas=not args.no_captcha,
        register_username=args.register_username,
        out_dir=Path(args.out_dir),
    )
    print(json.dumps(res, indent=2, default=str))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
