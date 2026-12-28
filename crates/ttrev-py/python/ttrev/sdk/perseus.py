
import time
import uuid
import hashlib
from typing import Any, Dict

class PerseusEngine:
    def __init__(self, device_id: str = None, sdk_version: str = "2.1.0", module_base: int = None):
        self.device_id = device_id or "0"
        self.sdk_version = sdk_version
        self.session_uuid = str(uuid.uuid4())  # Session ID - persists per session
        self.kd_state: Dict[str, Any] = {}  # SDK storage (persists across requests)
        self.launch_count = 0
        self.module_base = module_base or int(time.time() * 1000)  # Memory address feature
        self.sdk_seed = f"perseus_sdk_v{sdk_version.split('.')[0]}"
    
    def compute_feature_chain(self) -> str:
        """FL: 5-element deterministic chain using SHA-256"""
        chain_elements = [
            self.sdk_seed,
            str(self.launch_count),
            self.sdk_version,
            self.session_uuid[:16],
            "1" if self.kd_state else "0",
        ]
        return hashlib.sha256("|".join(chain_elements).encode("utf-8")).hexdigest()[:32]
    
    def update_kd_state(self, key: str, value: Any) -> None:
        self.kd_state[key] = str(value)
    
    def get_kd_state(self) -> str:
        kd_parts = [f"{k}={v}" for k, v in sorted(self.kd_state.items())]
        return "&".join(kd_parts) if kd_parts else "empty"
    
    def compute_perseus_header(self, path: str, method: str = "GET", timestamp_ms: int = None) -> Dict[str, str]:
        if timestamp_ms is None:
            timestamp_ms = int(time.time() * 1000)
        
        fl = self.compute_feature_chain()
        kd_str = self.get_kd_state()
        token_addr = hex(self.module_base + 0x1000)
        
        header_data = f"{method}|{path}|{timestamp_ms}|{fl}|{kd_str}|{token_addr}|{self.session_uuid}"
        hash_val = hashlib.sha256(header_data.encode("utf-8")).hexdigest()[:16]
        
        return {
            "X-Perseus": f"{hash_val}.{timestamp_ms}",
            "X-Perseus-Session": self.session_uuid,
            "X-Perseus-Fl": fl,
        }
