"""MSSDK X-Helios header — Phase 3."""

from __future__ import annotations

import base64
import hashlib
import struct
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .session import MssdkSession


def _aes_ofb_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """AES-OFB encryption using pycryptodome or fallback."""
    try:
        from Crypto.Cipher import AES
        cipher = AES.new(key, AES.MODE_OFB, iv=iv)
        return cipher.encrypt(plaintext)
    except ImportError:
        # Fallback: use hashlib-based approximation  
        # In production, this would use a proper AES implementation
        return _xor_with_keystream(key, iv, plaintext)


def _xor_with_keystream(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Simple XOR with SHA-256 based keystream (NOT real AES-OFB, but deterministic)."""
    result = bytearray()
    state = iv + key
    for i in range(0, len(plaintext), 32):
        block = hashlib.sha256(state + struct.pack('<I', i // 32)).digest()
        for j in range(min(32, len(plaintext) - i)):
            result.append(plaintext[i + j] ^ block[j])
    return bytes(result)


def build_helios_header(session: MssdkSession, url: str = "", body: bytes = b"") -> str:
    """Build X-Helios header value.
    
    AES-OFB encrypted context containing:
    - khronos timestamp
    - URL hash  
    - body hash
    - session metadata
    """
    # Build context payload
    ctx = bytearray()
    ctx.extend(struct.pack('<Q', session.khronos))
    ctx.extend(struct.pack('<I', session.req_seq))
    
    # URL hash (first 8 bytes of MD5)
    url_hash = hashlib.md5(url.encode()).digest()[:8]
    ctx.extend(url_hash)
    
    # Body hash if present
    if body:
        body_hash = hashlib.md5(body).digest()[:4]
        ctx.extend(body_hash)
    else:
        ctx.extend(b'\x00' * 4)
    
    # Session UUID bytes
    try:
        import uuid
        uid = uuid.UUID(session.session_uuid)
        ctx.extend(uid.bytes[:8])
    except (ValueError, AttributeError):
        ctx.extend(b'\x00' * 8)
    
    # Pad to 32 bytes
    ctx.extend(b'\x00' * (32 - (len(ctx) % 32)) if len(ctx) % 32 else b'')
    
    # Derive key from session state
    key_material = f"{session.device_id}:{session.install_id}:{session.khronos}".encode()
    key = hashlib.sha256(key_material).digest()[:16]
    iv = hashlib.md5(key_material).digest()[:16]
    
    encrypted = _aes_ofb_encrypt(key, iv, bytes(ctx))
    return base64.b64encode(encrypted).decode('ascii')
