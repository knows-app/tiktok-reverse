"""SDI token management for TikTok MSSDK."""

import hashlib
import hmac
import json
import logging
import time
from typing import Any

# Set up logging
TTREV_SDI_LOG = logging.getLogger("ttrev.sdi")


class SDITokenManager:
    """
    SDI token manager for MSSDK channel.
    
    SDI (Security Data Identifier) token:
    - Unique device fingerprint used in MSSDK channel calls
    - Derived from device registration response + SDK state
    - Used in subsequent /passport/ and /service/ requests
    """

    def __init__(
        self,
        device_id: str | None = None,
        app_version: str = "48.4.2",
        sdk_version: str = "2.1.0",
    ) -> None:
        self.device_id = device_id or "0"
        self.app_version = app_version
        self.sdk_version = sdk_version
        self.sdi_token: str | None = None
        self._token_timestamp: float = 0
        
    def compute_sdi_token(
        self,
        device_state: dict[str, Any] | None = None,
    ) -> str:
        """
        Compute SDI token from device state.

        This token is derived from:
        - Device registration response
        - SDK fingerprint data
        - Request context
        """
        old_token = self.sdi_token
        if not device_state:
            # Generate fallback state
            device_state = {
                "device_id": self.device_id,
                "sdk_version": self.sdk_version,
                "app_version": self.app_version,
                "timestamp": int(time.time()),
            }

        # Serialize device state
        state_json = json.dumps(device_state, sort_keys=True, separators=(",", ":"))

        # Hash with app_version prefix
        hash_input = f"tiktok_sdi_{self.app_version}_{state_json}"
        import hashlib
        sdi_hash = hashlib.sha256(hash_input.encode()).hexdigest()[:20]

        # Use HMAC with SDK version as key
        key = f"tk_sdi_{self.sdk_version}".encode()
        sig = hmac.new(key, state_json.encode(), hashlib.sha256).hexdigest()[:16]

        new_token = f"{sdi_hash}.{sig}"
        self.sdi_token = new_token
        self._token_timestamp = time.time()

        if old_token is not None and new_token != old_token:
            TTREV_SDI_LOG.debug(f"SDI token refreshed: {old_token[:20]}... -> {new_token[:20]}...")
        return self.sdi_token

    def get_headers_for_sdi(self) -> dict[str, str]:
        """Return SDI-related headers for requests."""
        if not self.sdi_token:
            return {}
        
        return {
            "X-Sdi-Token": self.sdi_token,
            "X-App-Version": self.app_version,
            "X-Sdk-Version": self.sdk_version,
        }

    def is_token_expired(self, refresh_after: float = 3600) -> bool:
        """Check if token needs refresh."""
        elapsed = time.time() - self._token_timestamp
        return elapsed > refresh_after

    def refresh_with_response(
        self,
        device_register_response: dict[str, Any],
    ) -> str:
        """
        Refresh SDI token using device registration response.

        MSSDK channel typically includes SDI refresh data in device_register response.
        """
        TTREV_SDI_LOG.debug(f"Refreshing SDI token with device_register keys: {list(device_register_response.keys())[:10]}")
        # Merge response data with our state
        updated_state = {**device_register_response, "sdi_version": "1.0"}

        new_token = self.compute_sdi_token(updated_state)

        return new_token

    def is_token_expired(self, refresh_after: float = 3600) -> bool:
        """Check if token needs refresh."""
        elapsed = time.time() - self._token_timestamp
        expired = elapsed > refresh_after
        if expired:
            TTREV_SDI_LOG.warning(f"SDI token expired after {elapsed:.0f}s (threshold: {refresh_after}s)")
        return expired

    def get_fingerprint(self) -> dict[str, str]:
        """Return SDK fingerprint data used in signatures."""
        return {
            "sdk_id": f"mssdk_{self.sdk_version}",
            "device_id": self.device_id,
            "app_ver": self.app_version,
            "timestamp": int(time.time()),
        }
