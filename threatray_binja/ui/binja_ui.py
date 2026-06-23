"""Binary Ninja UI helpers shared across the view layer.

These wrap the parts of the ``binaryninjaui`` module the plugin needs and provide
main-thread marshaling, since the feature workflows run in background tasks while
all Qt interaction must happen on the UI thread.
"""
from typing import Callable, Optional, TypeVar

import binaryninja

from threatray_binja.logger import get_log

_log = get_log(__name__)
T = TypeVar('T')


def run_on_main_thread(fn: Callable[[], T]) -> T:
    """Run ``fn`` on Binary Ninja's UI thread and return its result.

    The feature services run inside a ``BackgroundTaskThread``; any Qt access
    (dialogs, result panes, clipboard) must be marshaled to the main thread.
    """
    box = {}

    def _wrapper():
        try:
            box['result'] = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised on caller thread
            box['error'] = exc

    binaryninja.execute_on_main_thread_and_wait(_wrapper)
    if 'error' in box:
        raise box['error']
    return box.get('result')  # type: ignore[return-value]


def open_result_pane(widget, title: str) -> None:
    """Open a QWidget as a dockable result pane in the active UI context.

    Must be called on the UI thread.
    """
    from binaryninjaui import UIContext, WidgetPane  # type: ignore

    context = UIContext.activeContext()
    if context is None:
        _log.error('No active UI context; cannot open result pane "%s"', title)
        return
    pane = WidgetPane(widget, title)
    context.openPane(pane)


def navigate_to_address(bv, address: int) -> None:
    """Navigate the active view to ``address``. Must be called on the UI thread."""
    from binaryninjaui import UIContext  # type: ignore

    context = UIContext.activeContext()
    if context is not None:
        frame = context.getCurrentViewFrame()
        if frame is not None and frame.navigate(bv, address, True, True):
            return
    # Fallback: ask the BinaryView to navigate its current view type.
    try:
        bv.navigate(bv.view_type, address)
    except Exception:  # noqa: BLE001
        _log.warning('Could not navigate to %s', hex(address))


def get_monospace_font(widget=None):
    """Return Binary Ninja's monospace font (for hash/address columns)."""
    try:
        from binaryninjaui import getMonospaceFont  # type: ignore
        return getMonospaceFont(widget)
    except Exception:  # noqa: BLE001
        from PySide6.QtGui import QFont
        return QFont('Monospace')


def show_message_box_main_thread(title: str, text: str) -> None:
    """Show a simple informational message box on the UI thread."""
    def _show():
        from binaryninja.interaction import show_message_box
        from binaryninja.enums import MessageBoxButtonSet, MessageBoxIcon
        show_message_box(title, text, MessageBoxButtonSet.OKButtonSet, MessageBoxIcon.InformationIcon)

    run_on_main_thread(_show)


def ask_yes_no_main_thread(title: str, text: str) -> Optional[bool]:
    """Show a Yes/No/Cancel box on the UI thread.

    Returns True for Yes, False for No, and None if cancelled (closed).
    """
    def _ask():
        from binaryninja.interaction import show_message_box
        from binaryninja.enums import MessageBoxButtonSet, MessageBoxButtonResult, MessageBoxIcon
        result = show_message_box(title, text, MessageBoxButtonSet.YesNoButtonSet, MessageBoxIcon.QuestionIcon)
        if result == MessageBoxButtonResult.YesButton:
            return True
        if result == MessageBoxButtonResult.NoButton:
            return False
        return None

    return run_on_main_thread(_ask)
