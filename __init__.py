"""Binary Ninja entry point: registers Container Pack when loaded by Binary Ninja."""

try:
    import binaryninja as _binaryninja
except ImportError:  # imported outside Binary Ninja (tests, command-line tools): nothing to register
    _binaryninja = None

if _binaryninja is not None:
    try:
        from .container_pack.plugin import register as _register

        _register()
    except Exception:  # a broken install must not vanish silently from the Plugins menu
        import traceback as _traceback

        _binaryninja.log_error("Container Pack failed to load:\n" + _traceback.format_exc())
