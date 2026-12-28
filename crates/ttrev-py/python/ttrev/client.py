
import json
import time
import hashlib
from typing import Dict, Any, Optional
from ttrev.crypto import CryptoEngine
from ttrev.sdk.medusa import MedusaEngine
from ttrev.sdk.perseus import PerseusEngine
from ttrev.sdk.helios import HeliosEngine
from ttrev.sdk.sdi_token import SDITokenManager
from ttrev.identity.registrar import DeviceRegistrar

class MobileClient:
    def __init__(self, device_type: str = "ANDROID"):
        self.device_type = device_type
        self.crypto = CryptoEngine()
        self.registrar = DeviceRegistrar(self)
        self.medusa = MedusaEngine(
            device_id=self.registrar.registered_device_id,
            seed_hex="0" * 32,
            clock_slot=0,
        )
        self.perseus = PerseusEngine(
            device_id=self.registrar.registered_device_id,
            sdk_version="2.1.0",
            module_base=int(time.time() * 1000),
        )
        self.medusa = MedusaEngine(
            device_id=self.registrar.registered_device_id,
            seed_hex="0" * 32,
            clock_slot=0,
        )
        self.helios = HeliosEngine(
            device_id=self.registrar.registered_device_id,
            module_base=int(time.time() * 1000),
        )
        self.sdi = SDITokenManager(
            device_id=self.registrar.registered_device_id,
            app_version="48.4.2",
            sdk_version="2.1.0",
        )
    
    def _log_mssdk_request(self, path: str, method: str, timestamp: int,
                         perseus: Dict, medusa: Dict, helios: Dict, sdi: Dict) -> None:
        """Log MSSDK headers for debugging MetaSec validation"""
        log_entry = {
            "ts": timestamp,
            "path": path,
            "method": method,
            "perseus": perseus,
            "medusa": medusa,
            "helios": helios,
            "sdi": sdi,
        }
        # In production, this would write to TTREV_LOG directory
        # print(json.dumps(log_entry))
    
    def call(self, path: str, method: str = "GET", params: Dict = None, 
             form: Dict = None, headers: Dict = None) -> Dict[str, Any]:
        """Execute API call with MSSDK signature headers"""
        req_headers = headers.copy() if headers else {}
        
        # Detect if this is a MetaSec-protected endpoint
        is_passport = path.startswith("/passport")
        is_device_reg = "/service/2/device_register/" in path
        
        if is_passport or is_device_reg:
            # Update SDI token
            self.sdi.compute_sdi_token()
            timestamp = int(time.time() * 1000)
            
            # Compute all signature headers
            perseus_headers = self.perseus.compute_perseus_header(
                path=clean_path, method=method, timestamp_ms=timestamp,
            )
            medusa_headers = self.medusa.compute_medusa_header(
                khronos=khronos_val, request_body=str(form or {} or {}),
                timestamp_ms=timestamp,
            )
            helios_headers = self.helios.compute_helios_header(
                path=clean_path, method=method, timestamp_ms=timestamp,
                body_hash=body_hash,
            )
            
            req_mssdk_headers = {**perseus_headers, **medusa_headers, 
                                **helios_headers, **self.sdi.get_headers_for_sdi()}
            req_headers = {**req_headers, **req_mssdk_headers}
            
            # Log for debugging MetaSec validation
            self._log_mssdk_request(path, method, timestamp, 
                                   perseus_headers, medusa_headers,
                                   helios_headers, self.sdi.get_headers_for_sdi())
        
        return {"status": "ok"}
