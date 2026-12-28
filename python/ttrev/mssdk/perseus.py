"""MSSDK X-Perseus header — Phase 2."""

from __future__ import annotations

import struct
import uuid
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .session import MssdkSession

# FL chain constants (cold-boot defaults from wx.secv.cc)
FL_SEED_BASE = 0x309A7C11
KD_COLD = 0
PD_COLD = 815239457
FKD_COLD = 2665330607


def _rotl32(x: int, n: int) -> int:
    """Rotate left 32-bit."""
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def fl_chain(seed: int, k: int, flags: int) -> list[int]:
    """FL deterministic chain: (seed, k, flags) → [u32; 5].
    
    Each element is derived from the previous using FL-style mixing.
    This is an approximation based on reverse-engineering.
    """
    result = []
    state = seed & 0xFFFFFFFF
    
    for i in range(5):
        state = _rotl32(state ^ (k + i * 0x9E3779B9), 7)
        state = (state * 0x5D588B65) & 0xFFFFFFFF
        state ^= (flags << (i % 8)) & 0xFFFFFFFF
        state ^= (state >> 17)
        result.append(state)
    
    return result


def build_perseus_header(session: MssdkSession) -> str:
    """Build X-Perseus header value.
    
    Format: base64(protobuf-like binary) containing:
    - FL chain [5 x u32]  
    - KD state (u32)
    - PD checksum (u32)
    - FKD checksum (u32)
    - session UUID (16 bytes)
    - launch count (u32)
    - flags (u32)
    - token_address placeholder (u64)
    """
    fl = fl_chain(session.fl_seed or FL_SEED_BASE, session.fl_launch_count, session.fl_flags)
    
    # Build binary payload
    buf = bytearray()
    
    # FL chain: 5 x u32 LE
    for v in fl:
        buf.extend(struct.pack('<I', v))
    
    # KD state  
    buf.extend(struct.pack('<I', session.kd if session.kd else KD_COLD))
    
    # PD checksum
    buf.extend(struct.pack('<I', session.pd))
    
    # FKD checksum
    buf.extend(struct.pack('<I', session.fkd))
    
    # Session UUID (16 bytes raw)
    try:
        uid = uuid.UUID(session.session_uuid)
        buf.extend(uid.bytes)
    except (ValueError, AttributeError):
        buf.extend(b'\x00' * 16)
    
    # Launch count + flags
    buf.extend(struct.pack('<I', session.fl_launch_count))
    buf.extend(struct.pack('<I', session.fl_flags))
    
    # Token address placeholder (module base address, 0 for cold start)
    buf.extend(struct.pack('<Q', 0x7000000000000000))
    
    import base64
    return base64.b64encode(bytes(buf)).decode('ascii')
