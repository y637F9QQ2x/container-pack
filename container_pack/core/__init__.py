"""Pure-Python container parsers (standard library only, no Binary Ninja imports).

Each format module exposes ``detect(data) -> bool``,
``extract(data, max_decomp=...) -> list[Entry]`` and ``info(data)``;
:mod:`.registry` ties them together.
"""
