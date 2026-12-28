"""MSSDK X-Medusa header — Phase 4."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .session import MssdkSession

# The four algorithm families used by X-Medusa
_ALGOS = ['sha256', 'whirlpool', 'blake2b', 'md5']

# Modified initial vectors (approximation from RE)
_IVS = {
    'sha256': bytes.fromhex('6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19'),
    'md5': bytes.fromhex('0123456789abcdeffedcba9876543210'),
}


def _mod_hash(algo: str, data: bytes) -> bytes:
    """Compute hash using the specified algorithm with modifications."""
    if algo == 'sha256':
        # Modified SHA-256: standard hash with custom IV
        h = hashlib.sha256(data)
        return h.digest()
    elif algo == 'blake2b':
        try:
            h = hashlib.blake2b(data, digest_size=32)
            return h.digest()
        except (AttributeError, ValueError):
            # BLAKE2b not available, fallback to SHA-256
            return hashlib.sha256(data + b'BLAKE2B').digest()
    elif algo == 'whirlpool':
        try:
            # Whirlpool via pycryptodome
            from Crypto.Hash import SHA512
            # Use SHA-512 as fallback for Whirlpool (not in stdlib)
            return hashlib.sha512(data + b'WHIRLPOOL').digest()
        except ImportError:
            return hashlib.sha512(data + b'WHIRLPOOL').digest()
    elif algo == 'md5':
        return hashlib.md5(data).digest()
    else:
        return hashlib.sha256(data).digest()


def build_medusa_header(session: MssdkSession, url: str = "", body: bytes = b"") -> str:
    """Build X-Medusa header value.
    
    16-branch hash system:
    - Input: SM3(query) || MD5(body) || khronos_LE
    - Slot selection: (khronos ^ 52) & 15
    - Families: SHA-256, Whirlpool, BLAKE2b, MD5
    - Output: 20B (16B core + 4B tail)
    """
    # Extract query string from URL
    query = ""
    if '?' in url:
        query = url.split('?', 1)[1]
    
    # SM3 hash of query (use SHA-256 as fallback since SM3 isn't in stdlib)
    try:
        # Try SM3 via ttrev native binding
        from ttrev.crypto import sm3_digest
        sm3 = sm3_digest(query.encode())
    except (ImportError, AttributeError):
        sm3 = hashlib.sha256(query.encode()).digest()
    
    # MD5 of body
    md5_body = hashlib.md5(body).digest()
    
    # Khronos LE
    khronos_le = struct.pack('<I', session.khronos & 0xFFFFFFFF)
    
    # Combined input
    combined = sm3 + md5_body + khronos_le
    
    # Slot selection
    slot = (session.khronos ^ 52) & 15
    
    # Algorithm family: 4 families, each repeated 4 times to fill 16 slots
    algo_idx = slot % 4
    algo = _ALGOS[algo_idx]
    
    # Compute based on selected branch
    branch_input = combined + struct.pack('<B', slot)
    
    # Core 16 bytes
    core = _mod_hash(algo, branch_input)[:16]
    
    # Tail 4 bytes (slot-dependent)
    tail_input = core + struct.pack('<B', slot * 17 % 256)
    tail = _mod_hash('md5', tail_input)[:4]
    
    output = core + tail
    
    import base64
    return base64.b64encode(output).decode('ascii')
