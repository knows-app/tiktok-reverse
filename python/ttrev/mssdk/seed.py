"""MSSDK get_seed endpoint — Phase 1.3."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
from urllib.parse import urlencode

if TYPE_CHECKING:
    from .session import MssdkSession

GET_SEED_URL = "https://mssdk22-normal-alisg.tiktokv.com/ms/get_seed"


def _parse_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Parse a protobuf varint, return (value, new_offset)."""
    value = 0
    shift = 0
    while offset < len(data):
        b = data[offset]
        offset += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            break
    return value, offset


def _parse_protobuf_simple(data: bytes) -> dict[int, int | bytes]:
    """Parse a simple protobuf message into dict of field_number -> value."""
    result = {}
    offset = 0
    while offset < len(data):
        if offset >= len(data):
            break
        tag, offset = _parse_varint(data, offset)
        field = tag >> 3
        wire = tag & 7
        
        if wire == 0:  # varint
            val, offset = _parse_varint(data, offset)
            result[field] = val
        elif wire == 2:  # length-delimited
            if offset >= len(data):
                break
            length, offset = _parse_varint(data, offset)
            result[field] = data[offset:offset + length]
            offset += length
        else:
            break
    return result


def fetch_seed(transport, session: MssdkSession) -> bool:
    """Call the get_seed endpoint and populate session.dyn_seed."""
    params = {
        "did": session.device_id,
        "iid": session.install_id,
    }
    url = f"{GET_SEED_URL}?{urlencode(params)}"
    
    headers = {
        "accept-encoding": "gzip",
    }
    
    try:
        resp = transport.post(url, headers=headers, body=b"", sign=True)
        if not resp.ok:
            print(f"[MSSDK] get_seed HTTP {resp.status}: {resp.text[:200]}")
            return False
        
        data = resp.content
        print(f"[MSSDK] get_seed raw: {len(data)} bytes, hex={data.hex()}")
        
        parsed = _parse_protobuf_simple(data)
        print(f"[MSSDK] get_seed parsed: {parsed}")
        
        # Field 1 = seed (uint32), Field 2 = algorithm
        if 1 in parsed and isinstance(parsed[1], int):
            session.dyn_seed = str(parsed[1])
            print(f"[MSSDK] get_seed OK: dyn_seed={session.dyn_seed} (0x{parsed[1]:08X})")
        
        if 2 in parsed and isinstance(parsed[2], int):
            session.dyn_algorithm = parsed[2]
            print(f"[MSSDK] algorithm={session.dyn_algorithm}")
        
        return session.dyn_seed is not None
        
    except Exception as e:
        print(f"[MSSDK] get_seed error: {e}")
        return False


def parse_seed_response(raw: bytes) -> dict | None:
    """Parse the get_seed protobuf response into seed data."""
    if not raw:
        return None
    return _parse_protobuf_simple(raw)
