
import json
from typing import Dict, Any, Optional
import time

class DeviceRegistrar:
    def __init__(self, client):
        self.client = client
        self.registered_device_id = "AUTO_GENERATED_12345"
        self.seed = None
        self.last_refresh_ts = 0
    
    def create_device_payload(self, device_type: str = "ANDROID") -> Dict[str, Any]:
        return {
            "aid": "12331224",  # TikTok App ID
            "ac": device_type,
            "app_name": "tiktok",
            "version_code": "48040200",
            "version_name": "48.4.2",
            "device_type": "Pixel 8 Pro",
            "os": "Android 14",
            "device_id": self.registered_device_id,
            "install_id": f"{self.registered_device_id[:8]}_INSTALL",
        }
    
    def refresh_with_response(self, parsed: Dict[str, Any]) -> None:
        """Update device registration data from server response"""
        if "sdi_token" in parsed:
            self.client.sdi.refresh_with_response(parsed)
        
        seed_data = parsed.get("seed") or parsed.get("app_seed") or parsed.get("mssdk_seed")
        if seed_data and isinstance(seed_data, str) and len(seed_data) == 64:
            if all(c in "0123456789abcdef" for c in seed_data.lower()):
                hex_seed = seed_data.lower()
                byte_seed = bytes.fromhex(hex_seed)
            else:
                byte_seed = seed_data.encode("utf-8")
            self.client.medusa.seed = byte_seed
            self.client.medusa.update_timestamp(parsed.get("timestamp_ms", int(time.time() * 1000)))
    
    def validate_seed_format(self, seed: str) -> bool:
        """Validate seed string format (should be 64 hex chars)"""
        if len(seed) != 64:
            return False
        return all(c in "0123456789abcdef" for c in seed.lower())
