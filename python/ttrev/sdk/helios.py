"""X-Helios header generation for TikTok MSSDK (auxiliary validation)."""

import hashlib
import hmac
import logging
import time
from typing import Any

# Set up logging
TTREV_HELIOS_LOG = logging.getLogger("ttrev.helios")


class HeliosEngine:
    """
    X-Helios header for TikTok MSSDK.
    
    According to MSSDK research:
    - Auxiliary validation layer (similar to X-Gorgon but simpler)
    - Validates device integrity and SDK version consistency
    - Computed via SHA-256 hash of request components
    - Often required alongside X-Khronos for certain endpoints
    """

    def __init__(
        self,
        device_id: str | None = None,
        module_base: int = 0,
    ) -> None:
        self.device_id = device_id or "0"
        self.module_base = module_base or int(time.time() * 1000)
        
    def compute_helios_header(
        self,
        path: str,
        method: str = "GET",
        timestamp_ms: int | None = None,
        body_hash: str | None = None,
    ) -> dict[str, str]:
        """
        Build X-Helios header for auxiliary validation.
        
        This layer validates:
        - Device integrity flags
        - SDK version consistency  
        - Request structure validation
        """
        if timestamp_ms is None:
            timestamp_ms = int(time.time() * 1000)
        
        # Helios uses a simple hash structure
        helios_data = (
            f"{method}"
            f"|{path}"
            f"|{timestamp_ms}"
            f"|{self.device_id}"
            f"|{hex(self.module_base)}"
        )
        
        if body_hash:
            helios_data += f"|{body_hash}"
        
        # SHA-256 hash
        import hashlib
        hash_val = hashlib.sha256(helios_data.encode()).hexdigest()[:24]
        
        # Build header with version indicator
        version = "v1.0"
        
        return {
            "X-Helios": f"{hash_val}.{version}",
            "X-Helios-Device": self.device_id,
        }

    def update_module_base(self, new_base: int) -> None:
        """Update module base timestamp."""
        old_base = self.module_base
        self.module_base = new_base
        TTREV_HELIOS_LOG.debug(f"Helios module_base updated: {old_base:#x} -> {new_base:#x}")
