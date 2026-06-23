from typing import Any

# the native function object provided by the disassembler; for Binary Ninja this is a
# binaryninja.Function. Typed as Any because the disassembler API is not importable in
# the headless test environment.
NativeFunction = Any  # type: ignore
