"""Logging for the Threatray Binary Ninja plugin.

Routes through Binary Ninja's logging subsystem when running inside Binary Ninja,
and falls back to the standard library ``logging`` module when imported headless
(e.g. in unit tests), so the same ``get_log`` API works in both environments.
"""
import logging

try:
    import binaryninja  # type: ignore

    _HAS_BN = True
except ImportError:  # running outside Binary Ninja (tests / tooling)
    _HAS_BN = False


LOGGING_LEVEL = logging.INFO
LOGGING_FORMAT: str = '%(asctime)s %(levelname)s:%(name)s:%(message)s'

if not _HAS_BN:
    logging.basicConfig(level=LOGGING_LEVEL, format=LOGGING_FORMAT)


class _BinaryNinjaLogAdapter:
    """Adapts Binary Ninja's ``Logger`` to the stdlib ``logging.Logger`` API used
    throughout the plugin (``debug``/``info``/``warning``/``error``)."""

    def __init__(self, name: str):
        self.__logger = binaryninja.log.Logger(0, name)

    def debug(self, message: str, *args, **_) -> None:
        self.__logger.log_debug(message % args if args else message)

    def info(self, message: str, *args, **_) -> None:
        self.__logger.log_info(message % args if args else message)

    def warning(self, message: str, *args, **_) -> None:
        self.__logger.log_warn(message % args if args else message)

    def error(self, message: str, *args, **_) -> None:
        self.__logger.log_error(message % args if args else message)

    def exception(self, message: str, *args, **_) -> None:
        self.__logger.log_error(message % args if args else message)


def get_log(name: str = 'plugin.threatray'):
    if _HAS_BN:
        return _BinaryNinjaLogAdapter(name)
    return logging.getLogger(name)
