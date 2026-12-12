"""The template's own secrets must never reach a running app."""
import logging

import pytest

from djast import settings as settings_module
from djast.settings import Settings


def _settings(**overrides):
    """Build a Settings instance with valid secrets, then apply overrides."""
    base = {
        "SECRET_KEY": "a-real-secret-that-is-not-from-the-template",
        "DATABASES": {"default": {"ENGINE": "sqlite", "PASSWORD": None}},
    }
    return Settings(**{**base, **overrides})


def test_valid_secret_is_accepted():
    assert _settings().SECRET_KEY


@pytest.mark.parametrize("key", sorted(settings_module._TEMPLATE_SECRET_KEYS))
def test_template_secret_key_is_rejected(key):
    with pytest.raises(ValueError, match="SECRET_KEY"):
        _settings(SECRET_KEY=key)


@pytest.mark.parametrize("pw", sorted(settings_module._TEMPLATE_DB_PASSWORDS))
def test_template_db_password_is_rejected(pw):
    with pytest.raises(ValueError, match="DB_PASSWORD"):
        _settings(DATABASES={"default": {"ENGINE": "postgresql", "PASSWORD": pw}})


def test_guard_is_not_gated_on_debug():
    """DEBUG defaults to True, so gating on it would skip the check entirely."""
    with pytest.raises(ValueError, match="SECRET_KEY"):
        _settings(SECRET_KEY="CHANGE-ME-generate-a-secret-key", DEBUG=True)
    with pytest.raises(ValueError, match="SECRET_KEY"):
        _settings(SECRET_KEY="CHANGE-ME-generate-a-secret-key", DEBUG=False)


# ---------------------------------------------------------------------------
# Production warns while a link URL points at localhost or the placeholder
# ---------------------------------------------------------------------------

_LOCAL_EMAIL_LINKS = {
    "EMAIL_VERIFICATION_URL": "http://localhost:3000/auth/verify-email",
    "PASSWORD_RESET_URL": "http://localhost:3000/auth/reset-password",
}
_REAL_EMAIL_LINKS = {
    "EMAIL_VERIFICATION_URL": "https://app.real.test/v",
    "PASSWORD_RESET_URL": "https://app.real.test/r",
}
_PROVIDERS_OFF = {"OAUTH_GOOGLE_ENABLED": False, "OAUTH_GITHUB_ENABLED": False}


def _link_warnings(caplog):
    return [
        r.getMessage() for r in caplog.records
        if r.name == "djast.settings" and r.levelno == logging.WARNING
    ]


def test_production_warns_about_localhost_email_links(caplog):
    with caplog.at_level(logging.WARNING):
        _settings(DEBUG=False, **_LOCAL_EMAIL_LINKS, **_PROVIDERS_OFF)

    warnings = _link_warnings(caplog)
    assert any("EMAIL_VERIFICATION_URL" in w for w in warnings)
    assert any("PASSWORD_RESET_URL" in w for w in warnings)
    assert not any("OAUTH_" in w for w in warnings)


def test_production_warns_about_the_template_placeholder(caplog):
    with caplog.at_level(logging.WARNING):
        _settings(
            DEBUG=False,
            PASSWORD_RESET_URL="https://yourdomain.com/auth/reset-password",
            EMAIL_VERIFICATION_URL="https://app.real.test/v",
            **_PROVIDERS_OFF,
        )

    warnings = _link_warnings(caplog)
    assert len(warnings) == 1
    assert "PASSWORD_RESET_URL" in warnings[0]


def test_no_link_warning_in_debug_or_with_real_links(caplog):
    with caplog.at_level(logging.WARNING):
        _settings(DEBUG=True, **_LOCAL_EMAIL_LINKS)
        _settings(DEBUG=False, **_REAL_EMAIL_LINKS, **_PROVIDERS_OFF)

    assert _link_warnings(caplog) == []


def test_oauth_redirects_are_checked_when_a_provider_is_on(caplog):
    with caplog.at_level(logging.WARNING):
        _settings(
            DEBUG=False,
            **_REAL_EMAIL_LINKS,
            OAUTH_GOOGLE_ENABLED=True,
            OAUTH_GITHUB_ENABLED=False,
            OAUTH_LOGIN_REDIRECT_URL="http://localhost:3000/auth/callback",
            OAUTH_LINK_REDIRECT_URL="http://localhost:3000/settings/accounts",
        )

    warnings = _link_warnings(caplog)
    assert any("OAUTH_LOGIN_REDIRECT_URL" in w for w in warnings)
    assert any("OAUTH_LINK_REDIRECT_URL" in w for w in warnings)
