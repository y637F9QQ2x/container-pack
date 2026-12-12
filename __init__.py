"""Binary Ninja entry point: registers Container Pack when loaded by Binary Ninja."""

try:
    from .container_pack.plugin import register as _r

    _r()
except ImportError as _exc:
    # Imported outside Binary Ninja (tests, command-line tools): nothing to register.  Any other missing
    # module is a broken install and must not vanish silently from the Plugins menu.
    if __package__ and (_exc.name or "").partition(".")[0] != "binaryninja":
        raise
