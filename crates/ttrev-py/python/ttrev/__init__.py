
"""
TikTok Reverse Engineering Python Package

Lazy-loaded to avoid circular imports with _native C extension.
"""

def __getattr__(name):
    # Only import when attribute is accessed
    if name == "_native":
        # Let Python resolve from ttrev._native (PyO3 module)
        import _native as _native_module
        return _native_module
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
