
import time
import json
import hashlib
import hmac
from typing import Dict, Any, Optional

class SDITokenManager:
    def __init__(self, device_id: str = None, app_version: str = "48.4.2", sdk_version: str = "2.1.0"):
        self.device_id = device_id or "0"
        self.app_version = app_version
        self.sdk_version = sdk_version
        self.sdi_token = None
        self._token_timestamp = 0
    
    def compute_sdi_token(self, device_state: Dict[str, Any] = None) -> str:
        if not device_state:
            device_state = {
                "device_id": self.device_id,
                "sdk_version": self.sdk_version,
                "app_version": self.app_version,
                "timestamp": int(time.time()),
            }
        
        state_json = json.dumps(device_state, sort_keys=True, separators=(",", ":"))
        hash_input = f"tiktok_sdi_{self.app_version}_{state_json}"
        sdi_hash = hashlib.sha256(hash_input.encode()).hexdigest()[:20]
        key = f"tk_sdi_{self.sdk_version}".encode()
        sig = hmac.new(key, state_json.encode(), hashlib.sha256).hexdigest()[:16]
        
        self.sdi_token = f"{sdi_hash}.{sig}"
        self._token_timestamp = time.time()
        return self.sdi_token
    
    def get_headers_for_sdi(self) -> Dict[str, str]:
        if not self.sdi_token:
            self.compute_sdi_token()
        return {
            "X-SDI-Token": self.sdi_token,
            "X-SDI-V": self.sdk_version,
        }
    
    def refresh_with_response(self, parsed: Dict[str, Any]) -> None:
        """Update SDI token and timestamp from server response"""
        if "sdi_token" in parsed:
            self.sdi_token = parsed["sdi_token"]
            if "timestamp_ms" in parsed:
                self._token_timestamp = int(parsed["timestamp_ms"])
