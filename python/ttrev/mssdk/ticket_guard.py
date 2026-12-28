"""Local tt-ticket-guard-client-data generator — ECDSA P-256."""
import json, base64, time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives import hashes

def generate_keypair() -> tuple[str, str]:
    """Returns (private_hex, public_b64). Call ONCE per device, store permanently."""
    sk = ec.generate_private_key(ec.SECP256R1())
    priv_hex = format(sk.private_numbers().private_value, "x")
    pub = sk.public_key()
    pub_b64 = base64.b64encode(
        pub.public_bytes(encoding=Encoding.X962, format=PublicFormat.UncompressedPoint)
    ).decode()
    return priv_hex, pub_b64

def build(priv_hex: str, path: str, ticket: str = "", ts: int | None = None) -> str:
    """Return base64-encoded JSON for tt-ticket-guard-client-data header."""
    ts = ts or int(time.time())
    sk = ec.derive_private_key(int(priv_hex, 16), ec.SECP256R1())
    msg = f"ticket={ticket}&path={path}&timestamp={ts}".encode()
    sig = sk.sign(msg, ec.ECDSA(hashes.SHA256()))
    data = {
        "req_content": "ticket,path,timestamp",
        "timestamp": ts,
        "ts_sign": "",
        "req_sign": base64.b64encode(sig).decode(),
    }
    return base64.b64encode(json.dumps(data).encode()).decode()
