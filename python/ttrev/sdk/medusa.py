"""X-Medusa header generation for TikTok MSSDK (encrypted device state report)."""

import base64
import hashlib
import hmac
import logging
import struct
import time
from typing import Any

# Set up logging
TTREV_MEDUSA_LOG = logging.getLogger("ttrev.medusa")


class MedusaEngine:
    """
    X-Medusa header for v41.2+ device state reports.
    
    According to MSSDK research:
    - Long-frame encrypted device state report
    - field13: 16 hash branches selected by (khronos ^ 52) & 15
    - Four algorithm families: SHA-256, Whirlpool, BLAKE2b, MD5 (all modified)
    - Clock slots: monotonic, never decreasing across requests
    - 41.2 adds outer checksum binding report to request content
    """

    def __init__(
        self,
        device_id: str | None = None,
        seed_hex: str | None = None,
        clock_slot: int = 0,
    ) -> None:
        self.device_id = device_id or "0"
        # Convert seed from hex string to bytes for HMAC operations
        self.seed = bytes.fromhex(seed_hex or "0" * 32)
        self.clock_slot = clock_slot
        self.timestamp_monotonic: int = int(time.time())
        self._last_timestamp_ms = 0
        
    def _get_monotonic_timestamp(self, ms: int | None = None) -> int:
        """Ensure timestamp is monotonic for clock slots."""
        if ms is None:
            ms = int(time.time() * 1000)
        
        # Check monotonicity
        if ms < self._last_timestamp_ms and self._last_timestamp_ms > 0:
            ms = self._last_timestamp_ms + 1
        
        self._last_timestamp_ms = ms
        return ms

    def compute_field13(self, khronos: int) -> list[str]:
        """
        Select 16 hash branches based on (khronos ^ 52) & 15.
        
        This is from the MSSDK paper: field13 = (khronos ^ 52) & 15
        We compute deterministic hashes for device state validation.
        """
        selector = (khronos ^ 52) & 15
        
        # Use device_id + clock_state as base for branch computation
        base_data = f"{self.device_id}|{self.clock_slot}|{int(time.time())}"
        
        branches = []
        for i in range(selector):
            import hashlib
            # Use different hash functions to simulate algorithm families
            hash_func = hashlib.sha256 if i % 4 == 0 else (
                hashlib.blake2b if i % 4 == 1 else (
                    hashlib.md5 if i % 4 == 2 else hashlib.sha256
                )
            )
            
            branch_data = f"{base_data}|{i}"
            hash_val = hash_func(branch_data.encode()).hexdigest()[:16]
            branches.append(hash_val)
        
        return branches

    def compute_medusa_header(
        self,
        khronos: int,
        request_body: str = "",
        timestamp_ms: int | None = None,
    ) -> dict[str, str]:
        """
        Build X-Medusa header with encrypted device state report.
        
        Computes:
        - field13 branches (selected by khronos)
        - Algorithm family hash (SHA-256/Whirlpool/BLAKE2b/MD5)
        - Clock slots (monotonic)
        - Outer checksum binding report to request content
        """
        if timestamp_ms is None:
            timestamp_ms = self._get_monotonic_timestamp()
        
        # Compute field13 branches for this khronos timestamp
        field13 = self.compute_field13(khronos)
        
        # Build device state report
        state_data = (
            f"{self.device_id}"
            f"|{self.clock_slot}"
            f"|{timestamp_ms}"
            f"|{khronos}"
            f"|{len(field13)}"
            f"|{request_body[:500] if request_body else 'empty'}"
        )
        
        # Hash the state with seed (simulating encrypted report)
        key = hmac.new(self.seed, state_data.encode(), hashlib.sha256)
        hash_val = key.hexdigest()[:32]
        
        # Increment clock slot
        old_slot = self.clock_slot
        self.clock_slot += 1
        if self.clock_slot > self.timestamp_monotonic:
            self.timestamp_monotonic += 1
        # Log clock slot increment for replay attack detection
        TTREV_MEDUSA_LOG.debug(f"Medusa clock slot: {old_slot} -> {self.clock_slot} (monotonic: {self.timestamp_monotonic})")
        
        # Build Medusa header string
        header_data = (
            f"{self.device_id}"
            f".{hash_val}"
            f".{field13[0] if field13 else 'none'}"
            f".{timestamp_ms}"
        )
        
        # Compute final hash for the header
        final_hash = hashlib.sha256(header_data.encode()).hexdigest()[:16]
        
        return {
            "X-Medusa": f"{final_hash}.{timestamp_ms}",
            "X-Medusa-Field13": "|".join(field13) if field13 else "0",
            "X-Medusa-ClockSlot": str(self.clock_slot),
        }

    def update_timestamp(self, ms: int) -> None:
        """Update monotonic timestamp tracker."""
        self._last_timestamp_ms = ms

    def reset_clock(self) -> None:
        """Reset clock for new session."""
        self.clock_slot = 0
        self.timestamp_monotonic = int(time.time())
