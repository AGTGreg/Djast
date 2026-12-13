"""Log helpers that keep third-party text out of log lines."""
from __future__ import annotations

import logging
import traceback


def log_exception(
    logger: logging.Logger,
    message: str,
    exc: BaseException,
    *args: object,
) -> None:
    """Log a failure by message, exception type and traceback frames.

    ``str(exc)`` is deliberately absent: an SMTP server can quote a
    recipient address in its error text.
    """
    logger.error(
        "%s (%s)\n%s",
        message % args if args else message,
        type(exc).__name__,
        "".join(traceback.format_tb(exc.__traceback__)),
    )
