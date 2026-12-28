"""MSSDK request signer integration — monkey-patches HTTP transport to add MSSDK headers."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

from .ticket_guard import generate_keypair, build as build_ticket_guard
from .device_guard import build_device_token, build_device_guard
from .perseus import build_perseus_header
from .helios import build_helios_header
from .medusa import build_medusa_header
from .seed import fetch_seed, parse_seed_response

if TYPE_CHECKING:
    from .session import MssdkSession


class MssdkSigner:
    """Manages the full MSSDK signing lifecycle for a MobileClient."""
    
    def __init__(self, session: MssdkSession):
        self.session = session
        self._seed_fetched = False
        if not hasattr(session, "ticket_guard_private") or not session.ticket_guard_private:
            priv, pub = generate_keypair()
            session.ticket_guard_private = priv
            session.ticket_guard_public = pub
            session.device_guard_private = priv
            session.device_guard_public = pub
        self._device_reported = False
        self._token_obtained = False
        self._activated = False
    
    def headers_for(self, url: str, body: bytes = b"") -> dict[str, str]:
        """Return MSSDK headers dict for the current request."""
        hdrs = {}
        
        try:
            hdrs["x-perseus"] = build_perseus_header(self.session)
        except Exception as e:
            print(f"[MSSDK] X-Perseus error: {e}")
        
        try:
            hdrs["x-medusa"] = build_medusa_header(self.session, url, body)
        except Exception as e:
            print(f"[MSSDK] X-Medusa error: {e}")
        
        try:
            hdrs["x-helios"] = build_helios_header(self.session, url, body)
        except Exception as e:
            print(f"[MSSDK] X-Helios error: {e}")
        
        # Device-guard (skip on device_register and dsign bootstrap itself)
        try:
            from urllib.parse import urlparse
            path = urlparse(url).path
            if path not in ("/service/2/device_register/", "/service/2/dsign/"):
                dt = self.session.device_token or build_device_token(self.session.device_id, self.session.install_id, ts=self.session.khronos)
                dts = getattr(self.session, "dtoken_sign", None) or ""
                dg = build_device_guard(self.session.device_guard_private, dt, path, ts=self.session.khronos, dtoken_sign=dts)
                hdrs["tt-device-guard-client-data"] = dg
                hdrs["tt-device-guard-iteration-version"] = "1"
        except Exception as e:
            pass

        # Ticket-guard
        try:
            from urllib.parse import urlparse
            path2 = urlparse(url).path
            if path2 not in ("/service/2/device_register/", "/service/2/dsign/"):
                tg = build_ticket_guard(self.session.ticket_guard_private, path2, ticket="", ts=self.session.khronos)
                hdrs["tt-ticket-guard-client-data"] = tg
                hdrs["tt-ticket-guard-public-key"] = self.session.ticket_guard_public
                hdrs["tt-ticket-guard-version"] = "3"
                hdrs["tt-ticket-guard-iteration-version"] = "1"
        except Exception as e:
            pass

        return hdrs
    
    def run_get_seed(self, transport) -> bool:
        """Run the get_seed flow to fetch a dynamic seed from TikTok."""
        if self._seed_fetched:
            return True
        
        try:
            ok = fetch_seed(transport, self.session)
            if ok:
                self._seed_fetched = True
                print(f"[MSSDK] get_seed OK: dyn_seed={self.session.dyn_seed}")
                return True
        except Exception as e:
            print(f"[MSSDK] get_seed FAILED: {e}")
        
        return False
    
    def run_device_report(self, transport) -> bool:
        """Send device_report to TikTok."""
        if self._device_reported:
            return True
        
        try:
            url = f"https://mssdk22-normal-alisg.tiktokv.com/ms/device_report?did={self.session.device_id}&iid={self.session.install_id}"
            headers = {
                "content-type": "application/octet-stream",
                "x-perseus": build_perseus_header(self.session),
            }
            resp = transport.post(url, headers=headers, body=b"", sign=True)
            if resp.ok:
                self._device_reported = True
                print(f"[MSSDK] device_report OK: {resp.status}")
                return True
            else:
                print(f"[MSSDK] device_report returned {resp.status}: {resp.text[:200]}")
        except Exception as e:
            print(f"[MSSDK] device_report FAILED: {e}")
        
        return False
    
    def run_get_token(self, transport) -> bool:
        """Obtain SDI token via get_token endpoint."""
        if self._token_obtained:
            return True
        
        try:
            url = f"https://mssdk22-normal-alisg.tiktokv.com/ms/get_token?did={self.session.device_id}&iid={self.session.install_id}"
            headers = {
                "content-type": "application/octet-stream",
            }
            resp = transport.post(url, headers=headers, body=b"", sign=True)
            if resp.ok:
                try:
                    data = resp.json()
                    if "token" in data:
                        self.session.device_token = data["token"]
                    elif "device_token" in data:
                        self.session.device_token = data["device_token"]
                    self._token_obtained = True
                    print(f"[MSSDK] get_token OK: token={set if self.session.device_token else missing}")
                    return True
                except json.JSONDecodeError:
                    print(f"[MSSDK] get_token protobuf response: {resp.content.hex()[:100]}")
            else:
                print(f"[MSSDK] get_token returned {resp.status}: {resp.text[:200]}")
        except Exception as e:
            print(f"[MSSDK] get_token FAILED: {e}")
        
        return False
    
    def run_activate(self, transport) -> bool:
        """Device activation (app_alert_check)."""
        if self._activated:
            return True
        
        try:
            url = f"https://log-va.tiktokv.com/service/2/app_alert_check/?aid=1233&device_id={self.session.device_id}&iid={self.session.install_id}"
            resp = transport.get(url, sign=True)
            if resp.ok:
                self._activated = True
                print(f"[MSSDK] activate OK: {resp.status}")
                return True
            else:
                print(f"[MSSDK] activate returned {resp.status}: {resp.text[:200]}")
        except Exception as e:
            print(f"[MSSDK] activate FAILED: {e}")
        
        return False
    
    def run_birth(self, transport) -> bool:
        """Birth warmup — throwaway sign requests to warm device state."""
        try:
            for i in range(2):
                url = f"https://api16-normal-useast5.tiktokv.us/aweme/v1/config/get/?aid=1233&device_id={self.session.device_id}&iid={self.session.install_id}"
                resp = transport.get(url, sign=True)
                time.sleep(0.3)
            print(f"[MSSDK] birth warmup done")
            return True
        except Exception as e:
            print(f"[MSSDK] birth warmup error: {e}")
            return False
    
    def run_full_pipeline(self, transport) -> dict[str, bool]:
        """Execute the full MSSDK pipeline after device_register."""
        results = {
            "get_seed": self.run_get_seed(transport),
            "device_report": self.run_device_report(transport),
            "get_token": self.run_get_token(transport),
            "activate": self.run_activate(transport),
            "birth": self.run_birth(transport),
        }
        print(f"[MSSDK] Pipeline results: {json.dumps(results)}")
        return results


def patch_http_transport_for_mssdk(transport_or_cls, mssdk_signer: MssdkSigner):
    """Monkey-patch HttpTransport instance (or class) .send to inject MSSDK headers."""
    import types
    is_cls = isinstance(transport_or_cls, type)
    original_send = transport_or_cls.send

    def patched_send(self, method, url, *, headers=None, body=b"", sign=True,
                     sign_opts=None, check_url_device=True, **kwargs):
        mssdk_headers = mssdk_signer.headers_for(url, body)

        merged = dict(headers or {})
        existing_lower = {hk.lower(): hk for hk in merged}
        for k, v in mssdk_headers.items():
            kl = k.lower()
            if kl not in existing_lower or kl.startswith("tt-ticket-guard-") or kl.startswith("tt-device-guard-"):
                if kl in existing_lower and existing_lower[kl] != k:
                    merged.pop(existing_lower[kl], None)
                merged[k] = v
                existing_lower[kl] = k

        if is_cls:
            return original_send(
                self, method, url, headers=merged, body=body, sign=sign,
                sign_opts=sign_opts, check_url_device=check_url_device, **kwargs
            )
        return original_send(
            method, url, headers=merged, body=body, sign=sign,
            sign_opts=sign_opts, check_url_device=check_url_device, **kwargs
        )

    if is_cls:
        transport_or_cls.send = patched_send
    else:
        transport_or_cls.send = types.MethodType(patched_send, transport_or_cls)
    return original_send
