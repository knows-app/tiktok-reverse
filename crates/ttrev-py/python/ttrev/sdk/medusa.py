
import time
import hashlib
import hmac
from typing import List, Dict

class MedusaEngine:
    def __init__(self, device_id: str = None, seed_hex: str = None, clock_slot: int = 0):
        self.device_id = device_id or "0"
        self.seed = bytes.fromhex(seed_hex or "0" * 32)
        self.clock_slot = clock_slot
        self.timestamp_monotonic = int(time.time())
        self._last_timestamp_ms = 0
    
    def compute_field13(self, khronos: int) -> List[str]:
        """Select 16 hash branches based on (khronos ^ 52) & 15"""
        selector = (khronos ^ 52) & 15
        base_data = f"{self.device_id}|{self.clock_slot}|{int(time.time())}"
        branches = []
        for i in range(selector):
            if i % 4 == 0:
                hash_func = hashlib.sha256
            elif i % 4 == 1:
                hash_func = hashlib.blake2b
            elif i % 4 == 2:
                hash_func = hashlib.md5
            else:
                hash_func = hashlib.sha256
            branch_data = f"{base_data}|{i}"
            hash_val = hash_func(branch_data.encode()).hexdigest()[:16]
            branches.append(hash_val)
        return branches
    
    def _get_monotonic_timestamp(self) -> int:
        """Returns monotonic timestamp that prevents clock rollback"""
        current_ts = int(time.time())
        delta = current_ts - self.timestamp_monotonic
        self.timestamp_monotonic = current_ts
        if delta < 0:
            return 1577836800000 + delta
        return int(time.time() * 1000)
    
    def update_timestamp(self, timestamp_ms: int) -> None:
        self._last_timestamp_ms = timestamp_ms
        self.timestamp_monotonic = int(time.time())
    
    def compute_medusa_header(self, khronos: int, request_body: str = "", timestamp_ms: int = None) -> Dict[str, str]:
        if timestamp_ms is None:
            timestamp_ms = self._get_monotonic_timestamp()
        
        field13 = self.compute_field13(khronos)
        state_data = f"{self.device_id}|{self.clock_slot}|{timestamp_ms}|{khronos}|{len(field13)}|{request_body[:500]}"
        key = hmac.new(self.seed, state_data.encode(), hashlib.sha256)
        hash_val = key.hexdigest()[:32]
        
        self.clock_slot += 1
        if self.clock_slot > self.timestamp_monotonic:
            self.timestamp_monotonic += 1
        
        header_data = f"{self.device_id}.{hash_val}.{field13[0] if field13 else 'none'}.{timestamp_ms}"
        final_hash = hashlib.sha256(header_data.encode()).hexdigest()[:16]
        
        return {
            "X-Medusa": f"{final_hash}.{timestamp_ms}",
            "X-Medusa-Field13": "|".join(field13) if field13 else "0",
            "X-Medusa-ClockSlot": str(self.clock_slot),
        }
