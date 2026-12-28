"""MSSDK monotonic clock state — Phase 1.1."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field


@dataclass
class MssdkClock:
    """Immutable-after-first-request clock anchors required by MSSDK."""
    
    # ---- Written once, never changed after initialization ----
    first_launch_ts: int = 0      # UTC seconds
    app_start_ms: int = 0          # Process start in ms
    boot_time_ms: int = 0          # System boot time (app_start_ms - uptime)
    medusa_clock_origin: int = 0   # First khronos second, pinned after first request
    medusa_session_start_ms: int = 0
    session_uuid: str = ""
    
    # ---- Monotonic per-request (persisted across requests, never decreases) ----
    elapsed_ms: int = 0
    medusa_elapsed_ms: int = 0
    req_seq: int = 0               # Request sequence number
    
    def __post_init__(self) -> None:
        if self.session_uuid == "":
            self.session_uuid = str(uuid.uuid4())
        now_ms = time.time_ns() // 1_000_000
        if self.first_launch_ts == 0:
            self.first_launch_ts = now_ms // 1000
        if self.app_start_ms == 0:
            self.app_start_ms = now_ms
        if self.boot_time_ms == 0:
            self.boot_time_ms = self.app_start_ms  # approximation; real impl uses uptime
        if self.medusa_clock_origin == 0:
            self.medusa_clock_origin = now_ms // 1000
        if self.medusa_session_start_ms == 0:
            self.medusa_session_start_ms = now_ms
    
    def tick(self) -> None:
        """Advance monotonic counters for a new request."""
        now_ms = time.time_ns() // 1_000_000
        delta = now_ms - self.app_start_ms
        self.elapsed_ms = max(self.elapsed_ms, delta)
        self.medusa_elapsed_ms = max(
            self.medusa_elapsed_ms,
            now_ms - self.medusa_session_start_ms,
        )
        self.req_seq += 1
    
    def pin_medusa_origin(self) -> None:
        """Pin medusa_clock_origin to current khronos — call ONCE after first request."""
        self.medusa_clock_origin = time.time_ns() // 1_000_000_000
