"""X-Perseus header generation for TikTok MSSDK (feature chain + KD state)."""

import struct
import time
import uuid
import logging
from typing import Any

# Set up logging
TTREV_PERSEUS_LOG = logging.getLogger("ttrev.perseus")


class PerseusEngine:
    """
    X-Perseus header generation (TikTok MSSDK feature chain).
    
    According to MSSDK research (wx.secv.cc, 2026-11-27):
    - FL (feature chain): 5-element deterministic chain from SDK seed + launch count + callback flags
    - KD: key-value state from SDK provider storage (persists across requests)
    - session UUID: generated once per session, never changes
    - token_address: memory address feature tied to module base
    """

    def __init__(
        self,
        device_id: str | None = None,
        sdk_version: str = "2.1.0",
        module_base: int | None = None,
    ) -> None:
        self.device_id = device_id or "0"
        self.sdk_version = sdk_version
        self.session_uuid = str(uuid.uuid4())  # Perseus session ID - never changes per session
        self.kd_state: dict[str, Any] = {}  # Key-value SDK storage (persists across requests)
        self.launch_count = 0
        self.module_base = module_base or int(time.time() * 1000)  # Memory address feature
        
        # SDK seed for feature chain computation
        self.sdk_seed = f"perseus_sdk_v{sdk_version.split('.')[0]}"

    def compute_feature_chain(self) -> str:
        """
        FL (feature chain): 5-element deterministic chain from SDK seed + 
        launch count + callback flags.
        
        Uses SHA-256 for deterministic computation.
        """
        chain_elements = [
            self.sdk_seed,
            str(self.launch_count),
            self.sdk_version,
            self.session_uuid[:16],  # Session fingerprint
            "1" if self.kd_state else "0",  # KD state flag
        ]
        data = "|".join(chain_elements)
        import hashlib
        return hashlib.sha256(data.encode("utf-8")).hexdigest()[:32]

    def compute_perseus_header(
        self,
        path: str,
        method: str = "GET",
        timestamp_ms: int | None = None,
    ) -> dict[str, str]:
        """
        Build X-Perseus header with:
        - FL (feature chain)
        - KD (key-value state report)
        - session UUID
        - token_address (memory feature)
        
        Returns merged headers that can be set on a request.
        """
        if timestamp_ms is None:
            timestamp_ms = int(time.time() * 1000)
        
        fl = self.compute_feature_chain()
        
        # Build KD state string (persistent device state)
        kd_parts = [f"{k}={v}" for k, v in sorted(self.kd_state.items())]
        kd_str = "&".join(kd_parts) if kd_parts else "empty"
        
        # Token address feature (memory-based)
        token_addr = hex(self.module_base + 0x1000)
        
        # Construct Perseus header data
        header_data = f"{method}|{path}|{timestamp_ms}|{fl}|{kd_str}|{token_addr}|{self.session_uuid}"
        
        # Compute hash for the header (makes it tamper-resistant)
        import hashlib
        hash_val = hashlib.sha256(header_data.encode("utf-8")).hexdigest()[:16]
        
        return {
            "X-Perseus": f"{hash_val}.{timestamp_ms}",
            "X-Perseus-Session": self.session_uuid,
            "X-Perseus-Fl": fl,
        }

    def update_kd(self, key: str, value: str) -> None:
        """Add to KD state (persists across requests within a session)."""
        old_value = self.kd_state.get(key)
        self.kd_state[key] = value
        if old_value is not value:
            TTREV_PERSEUS_LOG.debug(f"KD state updated: {key} = {old_value!r} -> {value!r}")

    def clear_kd(self) -> None:
        """Clear KD state for a new session start."""
        TTREV_PERSEUS_LOG.debug(f"KD state cleared (session reset)")
        self.kd_state.clear()

    def increment_launch(self) -> None:
        """Track SDK launch count (used in feature chain)."""
        self.launch_count += 1
        TTREV_PERSEUS_LOG.debug(f"Launch count incremented: {self.launch_count}")

    def save_state(self, store: dict[str, Any]) -> None:
        """Save Perseus state to external store."""
        store.update({
            "perseus_session_uuid": self.session_uuid,
            "perseus_launch_count": self.launch_count,
            "perseus_kd_state": dict(self.kd_state),
        })

    def load_state(self, store: dict[str, Any]) -> None:
        """Load Perseus state from external store."""
        uuid_val = store.get("perseus_session_uuid")
        if uuid_val and uuid_val != self.session_uuid:
            # New session detected
            self.session_uuid = uuid_val
            self.clear_kd()
            self.launch_count = 0
        
        if "perseus_launch_count" in store:
            self.launch_count = store["perseus_launch_count"]
        
        if "perseus_kd_state" in store:
            self.kd_state.update(store["perseus_kd_state"])
