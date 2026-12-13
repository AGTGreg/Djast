"""POST /token refuses a cross-site browser request unless CORS lists its origin."""
import pytest

from djast.settings import settings
from auth.tests.helpers import auth_prefix, new_user_payload, strong_password

_OTHER_SITE = "https://elsewhere.example"


async def _signup(client, mode) -> dict:
    """Sign up a fresh user and return its login form."""
    payload, login_form = new_user_payload(mode, password=strong_password())
    resp = await client.post(f"{auth_prefix()}/signup", json=payload)
    assert resp.status_code == 201, resp.text
    return login_form


async def _login(client, login_form, headers):
    return await client.post(f"{auth_prefix()}/token", data=login_form, headers=headers)


async def test_login_refuses_a_cross_site_browser_post(auth_client):
    client, mode, _db = auth_client
    login_form = await _signup(client, mode)

    resp = await _login(client, login_form, {"Sec-Fetch-Site": "cross-site", "Origin": _OTHER_SITE})

    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"] == "Cross-site request refused."
    assert "refresh_token" not in resp.cookies


@pytest.mark.parametrize("headers", [
    {},  # curl, mobile apps: no Fetch Metadata
    {"Sec-Fetch-Site": "same-origin", "Origin": "https://test"},
    {"Sec-Fetch-Site": "same-site", "Origin": "https://app.test"},
    {"Sec-Fetch-Site": "none"},
])
async def test_login_accepts_requests_that_are_not_cross_site(auth_client, headers):
    client, mode, _db = auth_client
    login_form = await _signup(client, mode)

    resp = await _login(client, login_form, headers)

    assert resp.status_code == 200, resp.text


async def test_login_accepts_a_cross_site_post_from_a_listed_origin(auth_client, monkeypatch):
    client, mode, _db = auth_client
    monkeypatch.setattr(settings, "CORS_ALLOW_ORIGINS", [_OTHER_SITE])
    login_form = await _signup(client, mode)

    resp = await _login(client, login_form, {"Sec-Fetch-Site": "cross-site", "Origin": _OTHER_SITE})

    assert resp.status_code == 200, resp.text


async def test_login_wildcard_cors_exempts_no_cross_site_post(auth_client, monkeypatch):
    client, mode, _db = auth_client
    monkeypatch.setattr(settings, "CORS_ALLOW_ORIGINS", ["*"])
    login_form = await _signup(client, mode)

    resp = await _login(client, login_form, {"Sec-Fetch-Site": "cross-site", "Origin": _OTHER_SITE})

    assert resp.status_code == 403, resp.text
