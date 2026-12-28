"""MSSDK session state container — Phase 1.2."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Optional

from .clock import MssdkClock


@dataclass
class MssdkSession:
    """Holds all MSSDK state, shared across all signing components."""
    
    clock: MssdkClock
    device_id: str = ""
    install_id: str = ""
    build: str = "android-48.4.2"
    
    # ---- get_seed results (per-session) ----
    dyn_seed: Optional[str] = None        # MSSeedResponse.seed → X-Argus field 24
    dyn_algorithm: Optional[int] = None   # MSSeedResponse.algorithm → X-Argus field 26.1
    
    # ---- get_token / dsign results (per-session) ----
    device_token: Optional[str] = None     # SDI / dsign device_token
    dtoken_sign: Optional[str] = None      # dsign server signature (ts.1.MEQCI...)
    
    # ---- Perseus state (per-session) ----
    fl_seed: int = 0                       # SDK launch seed
    fl_launch_count: int = 0               # Launch count k
    fl_flags: int = 511                    # Callback registration flags
    kd: int = 0                            # Key-value state from SDK provider
    
    # ---- Medusa clock slots (per-request, growing) ----
    f17_slots: list = field(default_factory=list)
    
    # ---- Session UUID (fixed per session) ----
    session_uuid: str = field(default_factory=lambda: str(uuid.uuid4()))
    
    # ---- Pre-computed checksums (kd-derived) ----
    pd: int = 815239457                    # Cold-boot default from wx.secv.cc
    fkd: int = 2665330607                  # Cold-boot default
    
    def tick(self) -> None:
        """Advance per-request state."""
        self.clock.tick()
    
    @property
    def khronos(self) -> int:
        """Current khronos timestamp (UTC Unix epoch seconds)."""
        return (self.clock.app_start_ms + self.clock.elapsed_ms) // 1000 or int(self.clock.first_launch_ts)
    
    @property
    def req_seq(self) -> int:
        return self.clock.req_seq
    
    @property
    def is_warm(self) -> bool:
        """True if we have completed a get_seed cycle."""
        return self.dyn_seed is not None
