"""ttrev — TikTok mobile API client and native MetaSec signing engine."""

from __future__ import annotations

__version__ = "0.1.0"

def __getattr__(name):
    if name.startswith("_"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    # Crypto module
    if name in ("DEFAULT_BUILD_ID", "VERSION", "BadPaddingError", "CipherError",
                "DeviceMismatchError", "RequestSigner", "analyze_argus", "decrypt_log",
                "decrypt_log_gzip", "encrypt_log", "encrypt_log_gzip", "extract_tasks",
                "generate_nonce", "get_build", "guard_client_header", "guard_keygen",
                "guard_parse_server", "guard_sign", "guard_verify", "list_builds",
                "make_gorgon", "make_ladon", "open_argus", "open_ladon", "seal_argus",
                "sm3_digest", "task_digest", "verify_nonce", "xor_decode", "xor_encode"):
        from . import crypto
        return getattr(crypto, name)

    # Exceptions
    if name in ("AuthExpiredError", "CaptchaChallengeError", "ConfigurationError",
                "DeviceRegistrationError", "ExpiredRecordError", "HttpTransportError",
                "MediaUploadError", "MissingRecordError", "StateConflictError",
                "StoreError", "TtrevError", "UpstreamApiError"):
        from . import exceptions
        return getattr(exceptions, name)

    # Handsets
    if name in ("HANDSET_CATALOG", "NETWORK_PRESETS", "HandsetSpec", "NetworkPreset",
                "random_account", "random_device", "random_locale", "synthesize_device_id",
                "synthesize_install_id"):
        from . import handsets
        return getattr(handsets, name)

    # Params
    if name in ("append_query", "default_query_params", "format_user_agent",
                "registration_header_dict"):
        from . import params
        return getattr(params, name)

    # Provisioner
    if name in ("AccountProvisioner", "ProvisionOutcome", "generate_credentials"):
        from . import provisioner
        return getattr(provisioner, name)

    # Proxies
    if name in ("ProxyManager", "RotationPolicy", "mask_proxy_url", "parse_proxy_url"):
        from . import proxies
        return getattr(proxies, name)

    # Types
    if name in ("AccountState", "ActionReceipt", "DeviceProfile", "ExtractedTasks",
                "GuardCredentials", "LocaleConfig", "PostOptions", "PostReceipt",
                "SignedEnvelope", "StoredCookie", "TaskEntry", "UploadedAsset",
                "VodCredentials"):
        from . import types
        return getattr(types, name)

    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "AccountProvisioner",
    "ActionReceipt",
    "AuthExpiredError",
    "BadPaddingError",
    "CaptchaChallengeError",
    "CipherError",
    "ConfigurationError",
    "DEFAULT_BUILD_ID",
    "DeviceMismatchError",
    "DeviceProfile",
    "DeviceRegistrationError",
    "ExtractedTasks",
    "ExpiredRecordError",
    "GuardCredentials",
    "HandsetSpec",
    "HttpTransportError",
    "LocaleConfig",
    "MediaUploadError",
    "MissingRecordError",
    "NetworkPreset",
    "PostOptions",
    "PostReceipt",
    "ProvisionOutcome",
    "ProxyManager",
    "RequestSigner",
    "RotationPolicy",
    "SignedEnvelope",
    "StateConflictError",
    "StoreError",
    "StoredCookie",
    "TaskEntry",
    "TtrevError",
    "UploadedAsset",
    "UpstreamApiError",
    "VERSION",
    "VodCredentials",
    "append_query",
    "default_query_params",
    "format_user_agent",
    "registration_header_dict",
    "extract_tasks",
    "generate_credentials",
    "generate_nonce",
    "get_build",
    "guard_client_header",
    "guard_keygen",
    "guard_parse_server",
    "guard_sign",
    "guard_verify",
    "list_builds",
    "mask_proxy_url",
    "open_argus",
    "open_ladon",
    "parse_proxy_url",
    "random_account",
    "random_device",
    "random_locale",
    "seal_argus",
    "sm3_digest",
    "synthesize_device_id",
    "synthesize_install_id",
    "task_digest",
    "verify_nonce",
    "xor_decode",
    "xor_encode",
    "analyze_argus",
    "decrypt_log",
    "decrypt_log_gzip",
    "encrypt_log",
    "encrypt_log_gzip",
]
