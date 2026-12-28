"""Device-Guard bootstrap (/service/2/dsign/) + tt-device-guard-client-data generator."""
import base64, hashlib, json, time
from urllib.parse import urlencode
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _sha256_hex(val: object) -> str:
    return hashlib.sha256(str(val).encode()).hexdigest()


def build_device_token(did: str, iid: str, aid: str = "1233", av: str = "48.4.2",
                       idc: str = "no1a", ts: int | None = None) -> str:
    """Fallback local device_token string: 1|{json_payload}"""
    ts = ts or int(time.time())
    payload = json.dumps({
        "aid": int(aid), "av": av, "did": did, "iid": iid,
        "fit": str(ts), "s": 1, "idc": idc or "no1a", "ts": str(ts)
    }, separators=(",", ":"))
    return "1|" + payload


def build_device_guard(priv_hex: str, device_token: str, path: str,
                       ts: int | None = None, dtoken_sign: str = "") -> str:
    """Return base64-encoded JSON for tt-device-guard-client-data header."""
    ts = ts or int(time.time())
    sk = ec.derive_private_key(int(priv_hex, 16), ec.SECP256R1())
    msg = f"device_token={device_token}&path={path}&timestamp={ts}".encode()
    sig = sk.sign(msg, ec.ECDSA(hashes.SHA256()))
    data = {
        "device_token": device_token,
        "timestamp": ts,
        "req_content": "device_token,path,timestamp",
        "dtoken_sign": dtoken_sign,
        "dreq_sign": base64.b64encode(sig).decode(),
    }
    return base64.b64encode(json.dumps(data, separators=(",", ":")).encode()).decode()


def run_dsign(client, dsign_host: str = "https://log16-normal-no1a.tiktokv.eu") -> tuple[str, str]:
    """Call POST /service/2/dsign/ to obtain genuine TikTok device_token and dtoken_sign."""
    from ..crypto import encrypt_log_gzip
    from ..params import default_query_params

    dev = client.account.device
    w, sep, h = (dev.resolution or "1080x2400").partition("x")
    res_text = f"{h}x{w}" if sep else (w or h)
    app_ver = "48.4.2" if "48.4.2" in (client.account.build_id or "") else "48.1.3"
    dsign_payload = {
        "device_id": str(dev.device_id),
        "install_id": str(dev.install_id),
        "aid": 1233,
        "app_version": app_ver,
        "model": dev.model,
        "os": "Android",
        "openudid": dev.openudid,
        "google_aid": dev.google_aid or "",
        "properties_version": "android-1.0",
        "device_properties": {
            "device_model": _sha256_hex(dev.model),
            "device_manufacturer": _sha256_hex(dev.brand),
            "disk_size": _sha256_hex("64000000000"),
            "memory_size": _sha256_hex("3221225472"),
            "resolution": _sha256_hex(res_text),
        },
    }
    plain = json.dumps(dsign_payload, separators=(",", ":")).encode("utf-8")
    enc_body = encrypt_log_gzip(plain)

    q = default_query_params(dev, client.account.locale, build=client.account.build_id)
    q["from"] = "normal"
    q["from_error"] = "normal"
    q["tt_data"] = "a"
    dsign_url = f"{dsign_host.rstrip('/')}/service/2/dsign/?{urlencode(q)}"

    priv, pub = client.ensure_guard_keys()
    resp = client.transport.post(
        dsign_url,
        headers={
            "tt-ticket-guard-public-key": pub,
            "tt-device-guard-iteration-version": "1",
            "content-type": "application/octet-stream;tt-data=a",
            "accept": "application/json",
        },
        body=enc_body,
    )
    client._ingest_response(resp)
    sd = resp.headers.get("tt-device-guard-server-data", "")
    if not sd and resp.content:
        try:
            sd = (resp.json() or {}).get("tt-device-guard-server-data", "")
        except Exception:
            pass
    if sd:
        pad = (-len(sd)) % 4
        decoded = json.loads(base64.b64decode(sd + ("=" * pad)).decode("utf-8"))
        dt = str(decoded.get("device_token") or "")
        dts = str(decoded.get("dtoken_sign") or "")
        if dt and dts:
            client.mssdk.device_token = dt
            client.mssdk.dtoken_sign = dts
            updated_dev = client.account.device.model_copy(update={"device_token": dt})
            client.account.device = updated_dev
            client.transport.set_device(updated_dev)
            return dt, dts
    return "", ""
