
import time
import hashlib
from typing import Dict

class HeliosEngine:
    def __init__(self, device_id: str = None, module_base: int = 0):
        self.device_id = device_id or "0"
        self.module_base = module_base or int(time.time() * 1000)
    
    def compute_helios_header(self, path: str, method: str = "GET", timestamp_ms: int = None, body_hash: str = None) -> Dict[str, str]:
        if timestamp_ms is None:
            timestamp_ms = int(time.time() * 1000)
        
        helios_data = f"{method}|{path}|{timestamp_ms}|{self.device_id}|{hex(self.module_base)}"
        if body_hash:
            helios_data += f"|{body_hash}"
        
        hash_val = hashlib.sha256(helios_data.encode()).hexdigest()[:24]
        version = "v1.0"
        
        return {
            "X-Helios": f"{hash_val}.{version}",
            "X-Helios-Device": self.device_id,
        }
