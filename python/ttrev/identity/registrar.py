"""Device registration (`ttencrypt` & `json`) and captured session bootstrap."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from ..crypto import DEFAULT_BUILD_ID, encrypt_log_gzip
from ..exceptions import DeviceRegistrationError, HttpTransportError
from ..params import append_query, default_query_params, registration_header_dict
from ..proxies import parse_proxy_url
from ..types import AccountState, DeviceProfile, GuardCredentials, LocaleConfig, StoredCookie
from ..sdk.medusa import MedusaEngine
from ..sdk.sdi_token import SDITokenManager
from ..logs import full_body, full_headers, get_logger, log_event

_REG = get_logger("ttrev.registrar")

if TYPE_CHECKING:
    from ..client import MobileClient

JSON_REGISTER_URL = "https://log-boot.tiktokv.com/service/2/device_register/"
BINARY_REGISTER_URL = "https://log-va.tiktokv.com/service/2/device_register/"

RegisterMode = Literal["json", "ttencrypt"]


@dataclass(frozen=True)
class RegisteredIds:
    device_id: str
    install_id: str
    bd_did: str | None = None
    ssid: str | None = None
    device_token: str | None = None
    new_user: int | None = None
    has_tnc: bool = False


def _req_id(payload: Mapping[str, Any], key: str) -> str:
    val = payload.get(key)
    if isinstance(val, bool) or not isinstance(val, (str, int)) or val == "":
        raise DeviceRegistrationError(f"device registration missing {key}")
    return str(val)


def decode_register_response(payload: Any) -> RegisteredIds:
    if not isinstance(payload, dict):
        raise DeviceRegistrationError("device registration response must be a JSON object")
    did = (
        _req_id(payload, "device_id_str")
        if payload.get("device_id_str") not in (None, "")
        else _req_id(payload, "device_id")
    )
    iid = (
        _req_id(payload, "install_id_str")
        if payload.get("install_id_str") not in (None, "")
        else _req_id(payload, "install_id")
    )
    if did == "0" or iid == "0":
        raise DeviceRegistrationError("device registration returned placeholder id (0)")

    def _opt(key: str) -> str | None:
        v = payload.get(key)
        if v is None or v == "":
            return None
        if isinstance(v, bool) or not isinstance(v, (str, int)):
            raise DeviceRegistrationError(f"registration field {key} must be str or int")
        return str(v)

    nu = payload.get("new_user")
    return RegisteredIds(
        device_id=did,
        install_id=iid,
        bd_did=_opt("bd_did"),
        ssid=_opt("ssid"),
        device_token=_opt("device_token"),
        new_user=int(nu) if isinstance(nu, int) and not isinstance(nu, bool) else None,
        has_tnc=bool(payload.get("tnc_data")),
    )


class DeviceRegistrar:
    """Register and activate an Android device via binary log-crypto or JSON log-boot."""

    def __init__(
        self,
        client: MobileClient,
        *,
        mode: RegisterMode = "ttencrypt",
        endpoint: str | None = None,
    ) -> None:
        self.client = client
        self.mode = mode
        self.endpoint = endpoint or (JSON_REGISTER_URL if mode == "json" else BINARY_REGISTER_URL)

    def register(
        self,
        *,
        now_ms: int | None = None,
        overrides: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
        sign_opts: Mapping[str, Any] | None = None,
    ) -> RegisteredIds:
        dev = self.client.account.device
        if not dev.allow_unregistered and (not dev.device_id or not dev.install_id):
            raise ValueError("device_id and install_id required unless allow_unregistered is True")

        ms = now_ms if now_ms is not None else time.time_ns() // 1_000_000
        if ms < 0:
            raise ValueError("now_ms must be nonnegative")

        if not dev.openudid:
            dev.openudid = uuid.uuid4().hex[:16]
        if not dev.cdid:
            dev.cdid = str(uuid.uuid4())
        if not dev.clientudid:
            dev.clientudid = str(uuid.uuid4())
        if not dev.google_aid:
            dev.google_aid = str(uuid.uuid4())

        hdr = registration_header_dict(
            dev,
            self.client.account.locale,
            build=self.client.account.build_id,
            now_ms=ms,
            overrides=overrides,
        )
        envelope = {
            "magic_tag": "ss_app_log",
            "header": hdr,
            "time_sync": {},
            "_gen_time": ms,
        }
        plain = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

        q = default_query_params(
            dev,
            self.client.account.locale,
            build=self.client.account.build_id,
            now_ms=ms,
            extra={"req_id": hdr["req_id"]},
        )
        url = append_query(self.endpoint, q)

        req_hdrs = {k.lower(): str(v) for k, v in (extra_headers or {}).items()}
        req_hdrs["accept-encoding"] = "gzip"
        if self.mode == "json":
            body = plain
            req_hdrs["content-type"] = "application/json; charset=utf-8"
        else:
            body = encrypt_log_gzip(plain)
            req_hdrs["content-type"] = "application/octet-stream;tt-data=a"

        log_event(
            _REG,
            logging.INFO,
            "register.start",
            f"device_register mode={self.mode} -> {self.endpoint}",
            mode=self.mode,
            endpoint=self.endpoint,
            req_id=hdr["req_id"],
            body_len=len(body),
            model=dev.model,
            channel=dev.channel,
        )
        resp = self.client.transport.post(
            url,
            headers=req_hdrs,
            body=body,
            sign_opts=sign_opts,
            check_url_device=False,
        )
        if not resp.ok:
            log_event(
                _REG,
                logging.ERROR,
                "register.http_error",
                f"device_register HTTP {resp.status}",
                http_status=resp.status,
                body=resp.text[:500],
            )
            raise HttpTransportError(
                f"device registration HTTP {resp.status}",
                status_code=resp.status,
                body=resp.text[:500],
            )
        try:
            parsed = resp.json()
        except ValueError as exc:
            raise DeviceRegistrationError("device registration returned invalid JSON") from exc

        ids = decode_register_response(parsed)

        # Refresh MSSDK engines with registration response data
        # The response typically includes SDI token and seed-related data
        if self.client is not None and "sdi_token" in parsed:
            self.client.sdi.refresh_with_response(parsed)

        # Update Medusa seed if available in response (often "seed" or "app_seed")
        seed_data = parsed.get("seed") or parsed.get("app_seed") or parsed.get("mssdk_seed")
        if seed_data and isinstance(seed_data, str) and len(seed_data) == 64:
            # Convert hex string to bytes if needed
            if all(c in "0123456789abcdef" for c in seed_data.lower()):
                hex_seed = seed_data.lower()
                byte_seed = bytes.fromhex(hex_seed)
            else:
                byte_seed = seed_data.encode("utf-8")
            self.client.medusa.seed = byte_seed
            self.client.medusa.update_timestamp(parsed.get("timestamp_ms", int(time.time() * 1000)))
            log_event(
                _REG,
                logging.DEBUG,
                "register.seed",
                f"Medusa seed updated from device_register ({len(seed_data)} chars)",
                seed_prefix=seed_data[:16],
                seed_len=len(seed_data),
            )

        log_event(
            _REG,
            logging.INFO,
            "register.ok",
            f"device_register OK device_id={ids.device_id} install_id={ids.install_id}",
            http_status=resp.status,
            device_id=ids.device_id,
            install_id=ids.install_id,
            has_device_token=bool(ids.device_token),
            resp_keys=list(parsed.keys())[:20],
            resp_headers=full_headers(resp.headers),
            body=full_body(resp.content),
        )

        updated = dev.model_copy(
            update={
                "device_id": ids.device_id,
                "install_id": ids.install_id,
                "allow_unregistered": False,
                **({"device_token": ids.device_token} if ids.device_token else {}),
            }
        )
        self.client.account.device = updated
        if self.client.account.status == "unregistered":
            self.client.account.status = "device_ready"
        self.client.transport.set_device(updated)
        self.client.sync_cookies()
        return ids

    def activate(self, *, endpoint: str | None = None) -> dict[str, Any]:
        dev = self.client.account.device
        if not dev.device_id or not dev.install_id:
            raise ValueError("device_id and install_id are required before activation")
        base = endpoint or (
            "https://log-boot.tiktokv.com/service/2/app_alert_check/"
            if self.mode == "json"
            else "https://log-va.tiktokv.com/service/2/app_alert_check/"
        )
        q = default_query_params(dev, self.client.account.locale, build=self.client.account.build_id)
        log_event(_REG, logging.INFO, "activate.start", f"app_alert_check -> {base}", endpoint=base)
        resp = self.client.transport.get(append_query(base, q))
        if not resp.ok:
            log_event(
                _REG,
                logging.ERROR,
                "activate.http_error",
                f"activation HTTP {resp.status}",
                http_status=resp.status,
                body=resp.text[:300],
            )
            raise HttpTransportError(
                f"device activation HTTP {resp.status}",
                status_code=resp.status,
                body=resp.text[:300],
            )
        self.client.sync_cookies()
        try:
            data = resp.json()
            result = dict(data) if isinstance(data, dict) else {"raw": data}
            log_event(
                _REG,
                logging.INFO,
                "activate.ok",
                f"activation OK HTTP {resp.status}",
                http_status=resp.status,
                resp_keys=list(result.keys())[:20],
            )
            return result
        except ValueError:
            log_event(
                _REG,
                logging.WARNING,
                "activate.non_json",
                "activation returned non-JSON body",
                http_status=resp.status,
                body_preview=resp.text[:200],
            )
            return {"raw": resp.text}


def session_from_capture(
    *,
    account_id: str,
    device_id: str,
    install_id: str,
    build_id: str = DEFAULT_BUILD_ID,
    session_token: str | None = None,
    cookies: list[StoredCookie] | None = None,
    device_overrides: Mapping[str, Any] | None = None,
    locale_overrides: Mapping[str, Any] | None = None,
    guard: GuardCredentials | None = None,
    proxy_url: str | None = None,
) -> AccountState:
    device = DeviceProfile.model_validate(
        {
            "device_id": device_id,
            "install_id": install_id,
            "allow_unregistered": False,
            **dict(device_overrides or {}),
        }
    )
    locale = LocaleConfig.model_validate(dict(locale_overrides or {}))
    return AccountState(
        account_id=account_id,
        build_id=build_id,
        device=device,
        locale=locale,
        proxy_url=parse_proxy_url(proxy_url) if proxy_url else None,
        session_token=session_token,
        guard=guard or GuardCredentials(),
        cookies=list(cookies or []),
        status="authenticated" if session_token else "device_ready",
    )
