"""Failures are logged by type and frames, never by exception text."""
import logging

from djast.utils.logging import log_exception


def test_log_exception_keeps_the_message_type_and_frames_but_not_the_text(caplog):
    secret = "secret-" + "value"

    def _raise():
        raise RuntimeError(f"driver said {secret}")

    try:
        _raise()
    except RuntimeError as exc:
        with caplog.at_level(logging.ERROR, logger="djast.test.logging"):
            log_exception(
                logging.getLogger("djast.test.logging"),
                "Mail for user %s failed.",
                exc,
                7,
            )

    assert secret not in caplog.text
    assert "Mail for user 7 failed." in caplog.text
    assert "RuntimeError" in caplog.text
    assert "_raise" in caplog.text
