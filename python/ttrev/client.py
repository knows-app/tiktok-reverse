"""Session-aware TikTok API client unifying HttpTransport, TicketGuard, and captcha hooks."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode, urlsplit

from .logs import (
    full_body,
    full_headers,
    get_logger,
    log_event,
    redact,
    summarize_mapping,
)

TTREV_LOG = get_logger("ttrev.mssdk")
_LOG = get_logger("ttrev.client")

from .crypto import guard_client_header, guard_keygen, guard_parse_server
from .exceptions import (
    AuthExpiredError,
    CaptchaChallengeError,
    EmptyResponseError,
    HttpTransportError,
    UpstreamApiError,
)
from .http import HttpTransport, RawResponse
from .identity.captcha import ChallengeInput, ChallengeResolver
from .params import append_query, default_query_params, format_user_agent, get_build
from .sdk.perseus import PerseusEngine
from .sdk.medusa import MedusaEngine
from .sdk.helios import HeliosEngine
from .sdk.sdi_token import SDITokenManager
from .types import AccountState

_CHALLENGE_FIELDS = frozenset(
    {
        "captcha",
        "recaptcha",
        "recaptcha_token",
        "shark_ticket",
        "verify_ticket",
        "verify_center_decision_conf",
    }
)

_EXPIRED_CODES = frozenset({8, 9, 1006, 1007, "8", "9", "1006", "1007"})
# error_code 2013 on account-creation endpoints (passport/email/register/v2, …):
# a blanket pre-validation risk/integrity gate (empty description). Returns
# identically regardless of body fields, so it is NOT param validation.
_RISK_GATE_CODES = frozenset({2013, "2013"})


class MobileClient:
    """High-level TikTok mobile client handling signing, common params, TicketGuard, and retries."""

    # Per-instance request counter (correlates MSSDK + http logs)
    _request_id = 0

    def __init__(
        self,
        account: AccountState,
        *,
        transport: HttpTransport | None = None,
        resolver: ChallengeResolver | None = None,
    ) -> None:
        self.account = account
        self.resolver = resolver
        self._request_id = 0
        base_headers = {
            "user-agent": format_user_agent(account.device, account.locale, build=account.build_id),
            "accept-encoding": "gzip",
            "sdk-version": "2",
            "x-tt-bypass-dp": "1",
            **account.extra_headers,
        }
        self._owns_transport = transport is None
        self.transport = transport or HttpTransport(
            account.device,
            build=account.build_id,
            proxy=account.proxy_url,
            default_headers=base_headers,
        )
        if account.cookies:
            self.transport.restore_cookies(account.cookies)
        self.last_response: RawResponse | None = None

        # Initialize MSSDK engines for X-Perseus / X-Medusa / X-Helios / SDI headers.
        # These are refreshed from the device_register response (see DeviceRegistrar).
        device_id = account.device.device_id or "0"
        # MSSDK x-app-version must match the REAL build (U-A / query app_version),
        # never a hardcoded value. A mismatch (e.g. U-A 48.1.3 vs x-app-version
        # 48.4.2) is a bot signal that TikTok can detect.
        try:
            mssdk_app_version = get_build(account.build_id)["app_version"]
        except Exception:  # noqa: BLE001 - never fail client init on build lookup
            mssdk_app_version = device.app_version or "48.1.3"
        self.perseus = PerseusEngine(
            device_id=device_id,
            sdk_version="2.1.0",
            module_base=int(time.time() * 1000),
        )
        self.medusa = MedusaEngine(
            device_id=device_id,
            seed_hex="0" * 32,  # Updated from device_register response
            clock_slot=0,
        )
        self.helios = HeliosEngine(
            device_id=device_id,
            module_base=int(time.time() * 1000),
        )
        self.sdi = SDITokenManager(
            device_id=device_id,
            app_version=mssdk_app_version,
            sdk_version="2.1.0",
        )

        log_event(
            _LOG,
            logging.INFO,
            "client.init",
            "MobileClient initialized",
            device_id=device_id,
            install_id=account.device.install_id or "0",
            model=account.device.model,
            channel=account.device.channel,
            country=account.country if hasattr(account, "country") else None,
            build_id=account.build_id,
            api_host=account.locale.api_host,
            has_proxy=bool(account.proxy_url),
            proxy=redact("proxy_url", account.proxy_url),
            has_session_token=bool(account.session_token),
            resolver=type(resolver).__name__ if resolver is not None else None,
        )

    def _log_mssdk_request(
        self,
        path: str,
        method: str,
        timestamp_ms: int,
        perseus_headers: dict[str, str],
        medusa_headers: dict[str, str],
        helios_headers: dict[str, str],
        sdi_headers: dict[str, str],
    ) -> None:
        """Log MSSDK headers for debugging and analysis.

        The full header values are written verbatim to the file log; the console
        formatter redacts them (they are exposed under the ``headers`` field).
        """
        request_id = self._request_id
        self._request_id += 1

        merged = {**perseus_headers, **medusa_headers, **helios_headers, **sdi_headers}
        log_event(
            TTREV_LOG,
            logging.DEBUG,
            "mssdk.headers",
            f"MSSDK headers for {method} {path}",
            request_id=request_id,
            timestamp_ms=timestamp_ms,
            path=path,
            method=method,
            headers=full_headers(merged),
            clockslot=medusa_headers.get("X-Medusa-ClockSlot"),
            app_ver=sdi_headers.get("X-App-Version"),
            sdk_ver=sdi_headers.get("X-Sdk-Version"),
        )

    def _sync_resolver(self) -> None:
        hook = getattr(self.resolver, "attach_session", None)
        if callable(hook):
            try:
                hook(
                    device_id=self.account.device.device_id or "0",
                    install_id=self.account.device.install_id or "0",
                    channel=self.account.device.channel,
                    proxy=self.account.proxy_url,
                )
            except TypeError:
                hook(
                    device_id=self.account.device.device_id or "0",
                    install_id=self.account.device.install_id or "0",
                    channel=self.account.device.channel,
                )

    def ensure_guard_keys(self) -> tuple[str, str]:
        g = self.account.guard
        if g.private_hex and g.public_b64:
            return g.private_hex, g.public_b64
        priv, pub = guard_keygen(g.private_hex)
        g.private_hex = priv
        g.public_b64 = pub
        return priv, pub

    def _ingest_response(self, resp: RawResponse) -> None:
        self.last_response = resp
        tok = resp.headers.get("x-tt-token")
        if tok and self.account.session_token is not None:
            self.account.session_token = tok
        srv_tg = resp.headers.get("tt-ticket-guard-server-data")
        if srv_tg:
            try:
                parsed = guard_parse_server(srv_tg)
            except Exception:
                parsed = None
            if parsed is not None:
                self.account.guard.ticket = parsed[0]
                self.account.guard.ts_sign = parsed[1]

    def sync_cookies(self) -> AccountState:
        origins = [self.account.locale.api_host, self.account.locale.core_host]
        self.account.cookies = self.transport.dump_cookies(extra_origins=origins)
        return self.account

    def _prepare_headers(
        self,
        url: str,
        path: str,
        extra: Mapping[str, str] | None,
    ) -> dict[str, str]:
        is_passport = path.startswith("/passport/")
        hdrs: dict[str, str] = {k.lower(): str(v) for k, v in (extra or {}).items()}
        hdrs.setdefault("sdk-version", "2")
        hdrs.setdefault("x-tt-bypass-dp", "1")

        priv, pub = self.ensure_guard_keys()
        hdrs.setdefault("tt-ticket-guard-public-key", pub)
        hdrs.setdefault("tt-ticket-guard-version", "3")
        hdrs.setdefault("tt-ticket-guard-iteration-version", "0")

        if self.account.session_token:
            hdrs.setdefault("x-tt-token", self.account.session_token)
            if self.account.guard.ticket:
                hdrs.setdefault(
                    "tt-ticket-guard-client-data",
                    guard_client_header(
                        priv,
                        self.account.guard.ticket,
                        self.account.guard.ts_sign,
                        path,
                        int(time.time()),
                    ),
                )

        if is_passport:
            hdrs.setdefault("passport-sdk-version", "1")
            hdrs.setdefault("passport-sdk-settings", "x-tt-token")
            hdrs.setdefault("passport-sdk-sign", "x-tt-token")
            hdrs.setdefault("x-vc-bdturing-sdk-version", "2.4.4.i18n")
            ck = self.transport.cookies_for(url)
            csrf = ck.get("passport_csrf_token") or ck.get("passport_csrf_token_default")
            if csrf:
                hdrs.setdefault("x-tt-passport-csrf-token", csrf)

        return hdrs

    def decode_response(self, resp: RawResponse) -> dict[str, Any]:
        if not resp.ok:
            log_event(
                _LOG,
                logging.ERROR,
                "api.http_error",
                f"HTTP {resp.status} (not ok)",
                http_status=resp.status,
                body=full_body(resp.content),
            )
            raise HttpTransportError(
                f"upstream HTTP {resp.status}",
                status_code=resp.status,
                body=resp.text[:500],
            )
        if not resp.content:
            log_event(
                _LOG,
                logging.WARNING,
                "api.empty_body",
                "upstream returned empty 2xx body",
                http_status=resp.status,
                resp_headers=full_headers(resp.headers),
            )
            raise EmptyResponseError("upstream returned empty 2xx body", status_code=resp.status)
        try:
            payload = resp.json()
        except (ValueError, json.JSONDecodeError) as exc:
            log_event(
                _LOG,
                logging.ERROR,
                "api.bad_json",
                "upstream returned invalid JSON",
                exc=str(exc),
                body=full_body(resp.content),
            )
            raise UpstreamApiError("upstream returned invalid JSON", data=str(exc)) from exc
        if not isinstance(payload, dict):
            raise UpstreamApiError("upstream JSON root must be an object")

        data = payload.get("data")
        data_map = data if isinstance(data, dict) else {}
        message = payload.get("message")

        code = payload.get("error_code", payload.get("code"))
        if code in (None, 0, "0"):
            code = data_map.get("error_code", data_map.get("code"))

        status_code = payload.get("status_code")
        log_event(
            _LOG,
            logging.DEBUG,
            "api.decode",
            "response codes",
            error_code=code,
            status_code=status_code,
            message_field=message,
            data_keys=list(data_map.keys())[:20],
        )
        if status_code not in (None, 0, "0") and code in (None, 0, "0"):
            msg = str(payload.get("status_msg") or payload.get("message") or f"aweme error {status_code}")
            if status_code in _EXPIRED_CODES:
                raise AuthExpiredError(msg, code=status_code, data=payload)
            if any(bool(payload.get(k)) for k in _CHALLENGE_FIELDS) or status_code == 2136:
                raise CaptchaChallengeError(
                    msg,
                    code=status_code,
                    data=payload,
                    decision_conf=payload.get("verify_center_decision_conf"),
                    shark_ticket=payload.get("shark_ticket"),
                )
            raise UpstreamApiError(msg, code=status_code, data=payload)

        if (message in {"error", "exception"} or code not in (None, 0, "0")) and not data_map.get(
            "sms_code_key"
        ):
            desc = str(
                data_map.get("description")
                or payload.get("description")
                or data_map.get("message")
                or (message if message not in {None, "error", "exception"} else None)
                or f"api error {code}"
            )
            if any(bool(data_map.get(k)) for k in _CHALLENGE_FIELDS) or code in {
                2136,
                1105,
                1001,
                "2136",
                "1105",
                "1001",
            }:
                raise CaptchaChallengeError(
                    desc,
                    code=code,
                    data=data_map,
                    decision_conf=data_map.get("verify_center_decision_conf"),
                    shark_ticket=data_map.get("shark_ticket"),
                )
            if code in _EXPIRED_CODES:
                raise AuthExpiredError(desc, code=code, data=data_map)
            if code in _RISK_GATE_CODES:
                log_event(
                    _LOG,
                    logging.ERROR,
                    "api.risk_gate",
                    "account-creation risk/integrity gate (error_code 2013): "
                    "MSSDK signature rejected before field validation",
                    error_code=code,
                )
                raise UpstreamApiError(
                    "account-creation rejected by risk/integrity gate (2013)",
                    code=code,
                    data=data_map,
                )
            raise UpstreamApiError(desc, code=code, data=data_map)

        return payload

    def call(
        self,
        path: str,
        *,
        method: str = "POST",
        base_url: str | None = None,
        query: Mapping[str, Any] | None = None,
        form: Mapping[str, Any] | None = None,
        json_body: Any = None,
        raw_body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        include_common: bool = True,
        sign_opts: Mapping[str, Any] | None = None,
        check_url_device: bool = True,
        _allow_challenge_retry: bool = True,
    ) -> dict[str, Any]:
        host = (base_url or self.account.locale.api_host).rstrip("/")
        clean_path = urlsplit(path).path
        is_passport = clean_path.startswith("/passport/")
        is_device_reg = clean_path == "/service/2/device_register/"

        qparams: dict[str, Any] = {}

        if include_common:
            qparams.update(
                default_query_params(
                    self.account.device,
                    self.account.locale,
                    build=self.account.build_id,
                )
            )
        if is_passport:
            qparams.setdefault("passport-sdk-version", "1")
            if method.upper() == "GET":
                qparams.setdefault("account_sdk_source", "app")
                qparams.setdefault("multi_login", "1")
        if query:
            qparams.update({k: v for k, v in query.items() if v is not None})

        fields = dict(form or {})
        if is_passport and method.upper() != "GET" and raw_body is None and json_body is None:
            fields.setdefault("account_sdk_source", "app")
            fields.setdefault("multi_login", "1")

        url = append_query(host + path, qparams)
        req_headers = self._prepare_headers(url, clean_path, headers)

        # Build the request body BEFORE computing MSSDK headers (Helios hashes it).
        if method.upper() == "GET":
            if fields:
                url = append_query(url, fields)
            body_bytes = b""
        elif raw_body is not None:
            body_bytes = raw_body
        elif json_body is not None:
            body_bytes = json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            req_headers.setdefault("content-type", "application/json; charset=utf-8")
        else:
            body_bytes = urlencode([(k, str(v)) for k, v in fields.items()]).encode("utf-8")
            req_headers.setdefault("content-type", "application/x-www-form-urlencoded; charset=UTF-8")

        # Inject MSSDK headers for MetaSec-protected endpoints (after body is built).
        if is_passport or is_device_reg:
            import hashlib

            self.sdi.compute_sdi_token()
            timestamp = int(time.time() * 1000)

            perseus_headers = self.perseus.compute_perseus_header(
                path=clean_path,
                method=method,
                timestamp_ms=timestamp,
            )
            khronos_input = f"{clean_path}|{timestamp}|{method}"
            khronos_val = int(hashlib.sha256(khronos_input.encode()).hexdigest(), 16) & 0xFFFFFFFF
            medusa_headers = self.medusa.compute_medusa_header(
                khronos=khronos_val,
                request_body=str(form or {} or {}),
                timestamp_ms=timestamp,
            )
            body_hash = hashlib.sha256(body_bytes).hexdigest()[:16] if body_bytes else "none"
            helios_headers = self.helios.compute_helios_header(
                path=clean_path,
                method=method,
                timestamp_ms=timestamp,
                body_hash=body_hash,
            )

            req_mssdk_headers = {
                **perseus_headers,
                **medusa_headers,
                **helios_headers,
                **self.sdi.get_headers_for_sdi(),
            }
            req_headers = {**req_headers, **req_mssdk_headers}

            self._log_mssdk_request(
                path=clean_path,
                method=method,
                timestamp_ms=timestamp,
                perseus_headers=perseus_headers,
                medusa_headers=medusa_headers,
                helios_headers=helios_headers,
                sdi_headers=self.sdi.get_headers_for_sdi(),
            )

        log_event(
            _LOG,
            logging.INFO,
            "api.call",
            f"{method.upper()} {clean_path}",
            path=clean_path,
            method=method.upper(),
            host=host,
            is_passport=is_passport,
            is_device_register=is_device_reg,
            query=summarize_mapping({k: v for k, v in qparams.items()}),
            form=summarize_mapping(fields) if fields else None,
            has_json=json_body is not None,
            body_len=len(body_bytes),
            retry=_allow_challenge_retry is False,
        )

        resp = self.transport.send(
            method,
            url,
            headers=req_headers,
            body=body_bytes,
            sign_opts=sign_opts,
            check_url_device=check_url_device,
        )
        self._ingest_response(resp)
        try:
            result = self.decode_response(resp)
            log_event(
                _LOG,
                logging.INFO,
                "api.result",
                f"OK {method.upper()} {clean_path} (http {resp.status})",
                path=clean_path,
                http_status=resp.status,
                resp_keys=list(result.keys())[:20] if isinstance(result, dict) else None,
            )
            return result
        except CaptchaChallengeError as exc:
            log_event(
                _LOG,
                logging.WARNING,
                "api.captcha",
                f"captcha challenge on {clean_path}: code={exc.code}",
                path=clean_path,
                code=exc.code,
                message=str(exc),
                has_resolver=self.resolver is not None,
                will_retry=self.resolver is not None and _allow_challenge_retry,
            )
            if self.resolver is None or not _allow_challenge_retry:
                raise
            self._sync_resolver()
            answer = self.resolver.resolve(
                ChallengeInput(
                    code=exc.code,
                    message=str(exc),
                    decision_conf=exc.decision_conf,
                    shark_ticket=exc.shark_ticket,
                    raw_data=exc.data if isinstance(exc.data, dict) else {},
                )
            )
            log_event(
                _LOG,
                logging.INFO,
                "api.captcha.solved",
                f"captcha answer computed for {clean_path}",
                path=clean_path,
                has_captcha=bool(answer.captcha),
                has_recaptcha=bool(answer.recaptcha_token),
                has_verify_ticket=bool(answer.verify_ticket),
                extra_fields=list(answer.extra_fields),
            )
            retry_form = dict(form or {})
            retry_query = dict(query or {})
            if method.upper() == "GET" or json_body is not None:
                if answer.captcha:
                    retry_query["captcha"] = answer.captcha
                if answer.recaptcha_token:
                    retry_query["recaptcha_token"] = answer.recaptcha_token
                if answer.verify_ticket:
                    retry_query["verify_ticket"] = answer.verify_ticket
                retry_query.update(answer.extra_fields)
            else:
                if answer.captcha:
                    retry_form["captcha"] = answer.captcha
                if answer.recaptcha_token:
                    retry_form["recaptcha_token"] = answer.recaptcha_token
                if answer.verify_ticket:
                    retry_form["verify_ticket"] = answer.verify_ticket
                retry_form.update(answer.extra_fields)
            retry_headers = {**dict(headers or {}), **answer.extra_headers}
            return self.call(
                path,
                method=method,
                base_url=base_url,
                query=retry_query or query,
                form=retry_form if method.upper() != "GET" else form,
                json_body=json_body,
                raw_body=raw_body,
                headers=retry_headers,
                include_common=include_common,
                sign_opts=sign_opts,
                check_url_device=check_url_device,
                _allow_challenge_retry=False,
            )

    def close(self) -> None:
        if self._owns_transport:
            self.transport.close()

    def __enter__(self) -> MobileClient:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()
