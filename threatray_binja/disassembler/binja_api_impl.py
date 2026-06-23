"""Binary Ninja implementation of :class:`DisassemblerApi`.

This is the only place that talks to the Binary Ninja core API. It is the
counterpart of the IDA plugin's ``adapters/ida_api_impl.py``. See the module
docstrings and inline ``NOTE`` comments for the IDA features that have no direct
Binary Ninja equivalent and how they are approximated.
"""
import hashlib
from pathlib import Path
from typing import Optional

import binaryninja
from binaryninja import BinaryView, Function
from binaryninja.enums import AnalysisState, HighlightStandardColor
from binaryninja.highlight import HighlightColor

from threatray_binja.constants import PLUGIN_ID, PLUGIN_SETTINGS_FILE
from threatray_binja.domain.address import Address
from threatray_binja.domain.native_function import NativeFunction
from threatray_binja.logger import get_log
from threatray_binja.services.color_selector import convert_bgr_int_to_rgb_int
from threatray_binja.disassembler.disassembler_api import DisassemblerApi

log = get_log(__name__)

# Sentinel returned by ``get_default_color``. The application layer treats this
# value as "no specific color"; the adapter maps it to clearing any highlight.
# (IDA used idc.DEFCOLOR / 0xffffffff for the same purpose.)
DEFAULT_COLOR: int = 0xFFFFFFFF


class BinjaApiImpl(DisassemblerApi):
    """Adapts the active :class:`BinaryView` to the disassembler-agnostic API.

    A fresh instance is created per command invocation, bound to the current
    ``BinaryView``. When run from a background task, the task is passed in so the
    wait-box methods can surface progress text and cancellation.
    """

    def __init__(self, bv: BinaryView, task: Optional['binaryninja.BackgroundTask'] = None):
        self._bv = bv
        self._task = task

    # ------------------------------------------------------------------ theme
    def uses_dark_theme(self) -> bool:
        # NOTE: Binary Ninja has no direct "is dark theme" Python API, so we infer
        # it from the active Qt palette's window-background lightness. Falls back to
        # dark (BN's default) when the UI/palette is unavailable (e.g. headless).
        try:
            from PySide6.QtWidgets import QApplication
            app = QApplication.instance()
            if app is not None:
                window = app.palette().window().color()
                return window.lightness() < 128
        except Exception:  # noqa: BLE001
            pass
        return True

    # --------------------------------------------------------------- file info
    def get_hash_sha256_of_input_file(self) -> str:
        # IDA exposes the submitted file's SHA256 directly. BN does not, so we
        # hash the original file on disk (what Threatray analyzed); if that is
        # unavailable we fall back to hashing the raw (parent) view bytes.
        original = None
        try:
            original = self._bv.file.original_filename or self._bv.file.filename
        except Exception:  # noqa: BLE001
            original = None
        if original:
            try:
                with open(original, 'rb') as fp:
                    return hashlib.sha256(fp.read()).hexdigest()
            except OSError:
                log.warning('Could not read original file %s; hashing raw view instead', original)
        raw = self._bv.parent_view or self._bv
        data = raw.read(raw.start, len(raw))
        return hashlib.sha256(data).hexdigest()

    def get_imagebase(self) -> Address:
        return Address(self._bv.image_base)

    def is_dotnet_binary(self) -> bool:
        # NOTE: BN has no ``get_file_type_name`` equivalent. Heuristic only:
        # inspect the platform name and view type for a .NET / CLR marker.
        try:
            platform_name = self._bv.platform.name.lower() if self._bv.platform else ''
        except Exception:  # noqa: BLE001
            platform_name = ''
        view_type = (self._bv.view_type or '').lower()
        markers = ('dotnet', '.net', 'cil', 'clr')
        return any(m in platform_name for m in markers) or any(m in view_type for m in markers)

    # ----------------------------------------------------------------- waitbox
    def show_wait_box(self, text: str) -> None:
        # NOTE: BN has no modal wait box. The enclosing BackgroundTask surfaces
        # progress text in the status bar instead.
        if self._task is not None:
            self._task.progress = f'Threatray: {text}'

    def hide_wait_box(self) -> None:
        pass

    # ---------------------------------------------------------------- functions
    def get_function(self, address: Address) -> Optional[NativeFunction]:
        return self._bv.get_function_at(int(address))

    def get_function_name(self, address: Address) -> str:
        func = self._bv.get_function_at(int(address))
        return func.name if func else ''

    def set_function_name(self, address: Address, name: str) -> None:
        func = self._bv.get_function_at(int(address))
        if func is not None:
            func.name = name

    def get_function_comment(self, native_function: NativeFunction) -> str:
        # NOTE: BN has a single function comment; IDA's repeatable/non-repeatable
        # distinction does not apply.
        return native_function.comment if native_function else ''

    def set_function_comment(self, native_function: NativeFunction, comment: str) -> None:
        if native_function is not None:
            native_function.comment = comment

    # ------------------------------------------------------------------- color
    def set_function_color(self, address: Address, color: int):
        # NOTE: BN has no whole-function background color. We approximate it by
        # highlighting every basic block of the function.
        func = self._bv.get_function_at(int(address))
        if func is None:
            return
        highlight = self.__to_highlight_color(color)
        for block in func.basic_blocks:
            block.set_user_highlight(highlight)

    def set_xref_color(self, address: Address, color: int):
        # Color each instruction that references the function (xref source).
        highlight = self.__to_highlight_color(color)
        for ref in self._bv.get_code_refs(int(address)):
            if ref.function is not None:
                ref.function.set_user_instr_highlight(ref.address, highlight, ref.arch)

    def get_default_color(self) -> int:
        return DEFAULT_COLOR

    def __to_highlight_color(self, color_bgr: int) -> HighlightColor:
        """Convert an application-layer BGR color int to a BN ``HighlightColor``.

        The sentinel ``DEFAULT_COLOR`` clears the highlight.
        """
        if color_bgr == DEFAULT_COLOR:
            return HighlightColor(HighlightStandardColor.NoHighlightColor)
        rgb = convert_bgr_int_to_rgb_int(color_bgr)
        red = (rgb >> 16) & 0xFF
        green = (rgb >> 8) & 0xFF
        blue = rgb & 0xFF
        return HighlightColor(red=red, green=green, blue=blue)

    # ------------------------------------------------------------------- misc
    def load_custom_icon(self, plugin_icon_path: Path) -> int:
        # NOTE: PluginCommands carry no per-action icon in BN. Unused.
        return 0

    def is_auto_analysis_running(self) -> bool:
        return self._bv.analysis_progress.state != AnalysisState.IdleState

    def get_plugin_settings_path_and_create_parent_dir(self) -> Path:
        base = binaryninja.user_directory()
        path = Path(base) / PLUGIN_ID
        path.mkdir(parents=True, exist_ok=True)
        return path / PLUGIN_SETTINGS_FILE
