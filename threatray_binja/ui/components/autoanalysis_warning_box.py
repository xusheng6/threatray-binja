from threatray_binja.services.canceled_errors import CanceledError
from threatray_binja.ui import binja_ui


def show_autoanalysis_warning_box():
    """Warn that Binary Ninja analysis is still running and ask whether to continue.

    Raises :class:`CanceledError` if the user declines or cancels.
    """
    continue_workflow = binja_ui.ask_yes_no_main_thread(
        title='Binary Ninja analysis is running...',
        text='Note: Binary Ninja analysis is currently running.\n'
             'This means that not all information may be available for this functionality\n'
             'and therefore unexpected behaviour may occur.\n'
             'Do you want to continue?')
    if not continue_workflow:
        raise CanceledError
