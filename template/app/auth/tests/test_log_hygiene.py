"""Failure paths must log enough to diagnose, and no more than that."""
import logging
from unittest.mock import AsyncMock

import pytest

from auth import exceptions as auth_exceptions
from auth.tests.helpers import auth_prefix, new_user_payload, strong_password
from auth.utils import auth_backend, oauth
from auth.schemas import TokenData
from djast.settings import settings


class _Boom(Exception):
    """Stands in for an exception whose text a third party chose."""


def test_status_suffix_reports_http_status():
    exc = _Boom()
    exc.response = type("R", (), {"status_code": 401})()
    assert oauth._status_suffix(exc) == " (HTTP 401)"


def test_status_suffix_is_empty_without_a_response():
    assert oauth._status_suffix(_Boom("secret-bearing text")) == ""


async def test_oauth_failure_logs_the_type_not_the_text(caplog, monkeypatch):
    """The provider's own error text must not reach the log line.

    An httpx error's message carries the request URL and an Authlib
    ``OAuthError``'s text is chosen by the provider. Neither belongs in a line
    somebody may paste into a ticket.
    """
    secret = "https://provider/token?client_secret=SHOULD-NOT-BE-LOGGED"

    class _Client:
        async def fetch_token(self, *args, **kwargs):
            raise _Boom(secret)

    async def _ok_state(*args, **kwargs):
        return None

    monkeypatch.setattr(oauth, "validate_provider", lambda provider: None)
    monkeypatch.setattr(oauth, "_validate_state", _ok_state)
    monkeypatch.setattr(oauth, "_create_oauth_client", lambda provider: _Client())

    with caplog.at_level(logging.ERROR):
        with pytest.raises(auth_exceptions.OAuthError):
            await oauth.handle_callback(
                "google", "code", "state", "https://test/cb", None,
                state_cookie="state",
            )

    assert secret not in caplog.text
    assert "_Boom" in caplog.text, "the exception type is what we do want logged"


async def test_blacklist_failure_is_logged_before_failing_closed(
    caplog, monkeypatch,
):
    """A Redis outage must not reject tokens silently."""
    class _DeadRedis:
        async def get(self, *args, **kwargs):
            raise ConnectionError("redis is down")

    monkeypatch.setattr(auth_backend, "redis_client", _DeadRedis())
    token = TokenData(sub="1", type="access", exp=0, jti="j", iat=0)

    with caplog.at_level(logging.WARNING):
        result = await auth_backend.token_blacklist.is_blacklisted(token)

    assert result is True, "must still fail closed"
    assert "blacklist" in caplog.text.lower()


def _error_record(caplog, logger_name, exc_type):
    return next(
        (
            r for r in caplog.records
            if r.name == logger_name
            and r.levelno == logging.ERROR
            and r.exc_info
            and r.exc_info[0] is exc_type
        ),
        None,
    )


def _error_text(caplog, logger_name):
    return "\n".join(
        r.getMessage() for r in caplog.records
        if r.name == logger_name and r.levelno == logging.ERROR
    )


@pytest.mark.parametrize(
    "path, target, detail",
    [
        ("signup", "create_user", "An error occurred while creating the user."),
        ("token", "authenticate_user", "An error occurred during authentication."),
        ("refresh", "refresh_access_token", "An error occurred while refreshing the token."),
    ],
    ids=["signup-create_user", "token-authenticate_user", "refresh-refresh_access_token"],
)
async def test_unexpected_auth_errors_are_logged_with_a_traceback(
    auth_client, caplog, monkeypatch, path, target, detail,
):
    client, mode, _db = auth_client
    monkeypatch.setattr(
        auth_backend, target, AsyncMock(side_effect=RuntimeError("boom"))
    )
    payload, login_form = new_user_payload(mode, password=strong_password())
    url = f"{auth_prefix()}/{path}"

    with caplog.at_level(logging.ERROR):
        if path == "signup":
            resp = await client.post(url, json=payload)
        elif path == "token":
            resp = await client.post(url, data=login_form)
        else:
            resp = await client.post(url, headers={"Cookie": "refresh_token=x"})

    assert resp.status_code == 500
    assert resp.json()["detail"] == detail
    assert _error_record(caplog, "auth.views", RuntimeError)


async def test_unsent_reset_email_is_logged(auth_client, caplog, monkeypatch):
    client, mode, _db = auth_client
    payload, _login_form = new_user_payload(mode, password=strong_password())
    signup = await client.post(f"{auth_prefix()}/signup", json=payload)
    assert signup.status_code == 201, signup.text
    monkeypatch.setattr(auth_backend, "check_email_cooldown", AsyncMock())
    monkeypatch.setattr(
        "djast.utils.email.send_template_email",
        AsyncMock(side_effect=ConnectionError(f"smtp rejected {payload['email']}")),
    )

    with caplog.at_level(logging.ERROR):
        resp = await client.post(
            f"{auth_prefix()}/forgot-password", json={"email": payload["email"]}
        )

    assert resp.status_code == 200
    assert resp.json()["message"] == (
        "If an account with that email exists, a reset link has been sent."
    )
    text = _error_text(caplog, "auth.views")
    assert "ConnectionError" in text
    assert "File " in text
    assert payload["email"] not in caplog.text


async def test_unsent_signup_verification_email_is_logged(
    auth_client, caplog, monkeypatch,
):
    client, mode, _db = auth_client
    payload, _login_form = new_user_payload(mode, password=strong_password())
    monkeypatch.setattr(settings, "EMAIL_VERIFICATION", "optional")
    monkeypatch.setattr(auth_backend, "check_email_cooldown", AsyncMock())
    monkeypatch.setattr(
        "djast.utils.email.send_template_email",
        AsyncMock(side_effect=ConnectionError(f"smtp rejected {payload['email']}")),
    )

    with caplog.at_level(logging.ERROR):
        resp = await client.post(f"{auth_prefix()}/signup", json=payload)

    assert resp.status_code == 201, resp.text
    text = _error_text(caplog, "auth.utils.auth_backend")
    assert "ConnectionError" in text
    assert "File " in text
    assert payload["email"] not in caplog.text
