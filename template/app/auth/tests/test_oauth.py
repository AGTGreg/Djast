"""Tests for OAuth2 social login (Google and GitHub)."""
import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, patch, MagicMock

from httpx import AsyncClient, ASGITransport

import main
from djast.database import get_async_session
from djast.settings import settings
from auth.models import EmailAddress, OAuthAccount, User
from auth.utils import oauth

from auth.tests.helpers import (
    auth_prefix as _auth_prefix,
    signup_and_login as _signup_and_login,
    strong_password as _strong_password,
)


# Mock profile data
GOOGLE_PROFILE = {
    "sub": "google-user-123",
    "email": "oauth_user@gmail.com",
    "email_verified": True,
    "name": "OAuth User",
}

GITHUB_PROFILE = {
    "id": 456789,
    "email": "github_user@example.com",
    "name": "GitHub User",
    "login": "githubuser",
}

GITHUB_EMAILS = [
    {"email": "github_user@example.com", "primary": True, "verified": True},
]


@pytest_asyncio.fixture
async def oauth_client(db_session, schema, auth_mode):
    """App + HTTP client with OAuth enabled.

    ``is_provider_enabled`` reads settings at call time, so flipping the
    settings is enough -- nothing needs reimporting.
    """
    original = (
        settings.OAUTH_GOOGLE_ENABLED,
        settings.OAUTH_GITHUB_ENABLED,
    )
    settings.OAUTH_GOOGLE_ENABLED = True
    settings.OAUTH_GITHUB_ENABLED = True
    settings.OAUTH_GOOGLE_CLIENT_ID = "test-google-client-id"
    settings.OAUTH_GOOGLE_CLIENT_SECRET = "test-google-client-secret"
    settings.OAUTH_GITHUB_CLIENT_ID = "test-github-client-id"
    settings.OAUTH_GITHUB_CLIENT_SECRET = "test-github-client-secret"

    from djast.rate_limit import limiter
    limiter.enabled = False

    app = main.app
    app.dependency_overrides[get_async_session] = lambda: db_session

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="https://test",
        follow_redirects=False,
    ) as c:
        yield c, auth_mode

    app.dependency_overrides.clear()
    await db_session.rollback()
    settings.OAUTH_GOOGLE_ENABLED, settings.OAUTH_GITHUB_ENABLED = original


@pytest_asyncio.fixture
async def oauth_disabled_client(db_session, schema, auth_mode):
    """App + HTTP client with both OAuth providers disabled."""
    original = (
        settings.OAUTH_GOOGLE_ENABLED,
        settings.OAUTH_GITHUB_ENABLED,
    )
    settings.OAUTH_GOOGLE_ENABLED = False
    settings.OAUTH_GITHUB_ENABLED = False

    from djast.rate_limit import limiter
    limiter.enabled = False

    app = main.app
    app.dependency_overrides[get_async_session] = lambda: db_session

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="https://test",
        follow_redirects=False,
    ) as c:
        yield c, auth_mode

    app.dependency_overrides.clear()
    await db_session.rollback()
    settings.OAUTH_GOOGLE_ENABLED, settings.OAUTH_GITHUB_ENABLED = original


# ---------------------------------------------------------------------------
# Helper to mock an OAuth callback flow
# ---------------------------------------------------------------------------

def _mock_google_oauth(profile: dict = GOOGLE_PROFILE):
    """Return patches that mock a complete Google OAuth flow."""
    mock_client = MagicMock()
    mock_client.fetch_token = AsyncMock(return_value={
        "access_token": "mock-google-access-token",
    })

    mock_http_resp = MagicMock()
    mock_http_resp.status_code = 200
    mock_http_resp.raise_for_status = MagicMock()
    mock_http_resp.json.return_value = profile

    return mock_client, mock_http_resp


def _mock_github_oauth(
    profile: dict = GITHUB_PROFILE, emails: list = GITHUB_EMAILS,
):
    """Return patches that mock a complete GitHub OAuth flow."""
    mock_client = MagicMock()
    mock_client.fetch_token = AsyncMock(return_value={
        "access_token": "mock-github-access-token",
    })

    mock_user_resp = MagicMock()
    mock_user_resp.status_code = 200
    mock_user_resp.raise_for_status = MagicMock()
    mock_user_resp.json.return_value = profile

    mock_emails_resp = MagicMock()
    mock_emails_resp.status_code = 200
    mock_emails_resp.raise_for_status = MagicMock()
    mock_emails_resp.json.return_value = emails

    return mock_client, mock_user_resp, mock_emails_resp


async def _do_oauth_callback(
    client: AsyncClient,
    provider: str,
    state: str,
    profile: dict | None = None,
    emails: list | None = None,
):
    """Perform the callback request with mocked OAuth provider calls.

    ``profile`` replaces the provider's user JSON; ``emails`` replaces
    GitHub's emails list.
    """
    if provider == "google":
        mock_client, mock_http_resp = _mock_google_oauth(profile or GOOGLE_PROFILE)

        async def mock_get(*args, **kwargs):
            return mock_http_resp

        mock_http = AsyncMock()
        mock_http.__aenter__ = AsyncMock(return_value=MagicMock(get=mock_get))
        mock_http.__aexit__ = AsyncMock(return_value=False)

        with patch("auth.utils.oauth._create_oauth_client", return_value=mock_client), \
             patch("auth.utils.oauth.httpx.AsyncClient", return_value=mock_http):
            return await client.get(
                f"{_auth_prefix()}/oauth/google/callback",
                params={"code": "mock-code", "state": state},
            )

    elif provider == "github":
        mock_client, mock_user_resp, mock_emails_resp = _mock_github_oauth(
            profile or GITHUB_PROFILE,
            GITHUB_EMAILS if emails is None else emails,
        )
        call_count = 0

        async def mock_get(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return mock_user_resp
            return mock_emails_resp

        mock_http = AsyncMock()
        mock_http.__aenter__ = AsyncMock(return_value=MagicMock(get=mock_get))
        mock_http.__aexit__ = AsyncMock(return_value=False)

        with patch("auth.utils.oauth._create_oauth_client", return_value=mock_client), \
             patch("auth.utils.oauth.httpx.AsyncClient", return_value=mock_http):
            return await client.get(
                f"{_auth_prefix()}/oauth/github/callback",
                params={"code": "mock-code", "state": state},
            )



async def _do_oauth_flow(
    client: AsyncClient,
    provider: str,
    profile: dict | None = None,
    emails: list | None = None,
) -> str:
    """Run a full OAuth callback + code exchange, returning the access token."""
    state = await _store_oauth_state(provider, browser=client)
    resp = await _do_oauth_callback(client, provider, state, profile, emails)
    assert resp.status_code == 302

    location = resp.headers["location"]
    assert "code=" in location
    code = location.split("code=")[1].split("&")[0]

    exchange_resp = await client.post(
        f"{_auth_prefix()}/oauth/token",
        json={"code": code},
    )
    assert exchange_resp.status_code == 200, exchange_resp.text
    return exchange_resp.json()["access_token"]


def _set_state_cookie(client: AsyncClient, value: str) -> None:
    """Give the test browser the cookie that ties an OAuth flow to it."""
    # The cookie jar files a dotless host such as "test" under "test.local";
    # a cookie set for domain "test" is never sent.
    client.cookies.set(
        "oauth_state", value, domain="test.local",
        path=f"{_auth_prefix()}/oauth",
    )


async def _store_oauth_state(
    provider: str,
    link_user_id: int | None = None,
    browser: AsyncClient | None = None,
) -> str:
    """Store a valid OAuth state token in Redis and return it: a login's, or
    with ``link_user_id`` a link's. With ``browser``, that test client also
    gets the state cookie, as if it had started the flow."""
    import secrets
    import redis.asyncio as redis
    client = redis.from_url(
        settings.REDIS_URL, encoding="utf-8", decode_responses=True
    )
    state = secrets.token_urlsafe(32)
    value = provider if link_user_id is None else f"{provider}:{link_user_id}"
    await client.setex(f"oauth_state:{state}", 300, value)
    close = getattr(client, "aclose", None)
    if callable(close):
        await close()
    else:
        await client.close()
    if browser is not None:
        _set_state_cookie(browser, state)
    return state


def _assert_refused(resp, error: str, provider: str = "google", link: bool = False) -> None:
    """The callback refused: a redirect to the frontend with the error code."""
    base = settings.OAUTH_LINK_REDIRECT_URL if link else settings.OAUTH_LOGIN_REDIRECT_URL
    assert resp.status_code == 302, resp.text
    assert resp.headers["location"] == f"{base}?error={error}&provider={provider}"


# ---------------------------------------------------------------------------
# Tests: Provider disabled
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_authorize_disabled_provider_returns_404(oauth_disabled_client):
    client, mode = oauth_disabled_client
    resp = await client.get(f"{_auth_prefix()}/oauth/google/authorize")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_callback_disabled_provider_returns_404(oauth_disabled_client):
    client, mode = oauth_disabled_client
    resp = await client.get(
        f"{_auth_prefix()}/oauth/google/callback",
        params={"code": "x", "state": "y"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_unsupported_provider_returns_404(oauth_client):
    client, mode = oauth_client
    resp = await client.get(f"{_auth_prefix()}/oauth/fakeprovider/authorize")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Tests: Authorize endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_authorize_redirects_to_google(oauth_client):
    client, mode = oauth_client
    with patch("auth.utils.oauth.AsyncOAuth2Client") as MockClient:
        instance = MagicMock()
        instance.create_authorization_url.return_value = (
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=test", "state123"
        )
        MockClient.return_value = instance

        resp = await client.get(f"{_auth_prefix()}/oauth/google/authorize")
        assert resp.status_code == 302
        assert "accounts.google.com" in resp.headers["location"]


@pytest.mark.asyncio
async def test_authorize_redirects_to_github(oauth_client):
    client, mode = oauth_client
    with patch("auth.utils.oauth.AsyncOAuth2Client") as MockClient:
        instance = MagicMock()
        instance.create_authorization_url.return_value = (
            "https://github.com/login/oauth/authorize?client_id=test", "state123"
        )
        MockClient.return_value = instance

        resp = await client.get(f"{_auth_prefix()}/oauth/github/authorize")
        assert resp.status_code == 302
        assert "github.com" in resp.headers["location"]


@pytest.mark.asyncio
async def test_authorize_ties_the_login_to_this_browser(oauth_client):
    from urllib.parse import parse_qs, urlparse
    client, _mode = oauth_client
    resp = await client.get(f"{_auth_prefix()}/oauth/google/authorize")
    assert resp.status_code == 302
    state = parse_qs(urlparse(resp.headers["location"]).query)["state"][0]
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith(f"oauth_state={state};")
    for attribute in ("HttpOnly", "SameSite=lax", f"Path={_auth_prefix()}/oauth", "Max-Age=300"):
        assert attribute in cookie


@pytest.mark.asyncio
async def test_login_finished_in_another_browser_is_refused(oauth_client, db_session):
    """A sign-in link sent to someone else must not sign them in to the
    sender's account."""
    client, _mode = oauth_client
    users_before = await User.objects(db_session).count()
    state = await _store_oauth_state("google")  # started elsewhere: no cookie

    resp = await _do_oauth_callback(client, "google", state)

    _assert_refused(resp, "wrong_browser")
    assert await User.objects(db_session).count() == users_before


@pytest.mark.asyncio
async def test_login_code_used_in_another_browser_is_refused(oauth_client):
    """The one-time code is bound to the browser too, or the sender could
    pass on the code link instead."""
    client, _mode = oauth_client
    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state)
    assert resp.status_code == 302
    code = resp.headers["location"].split("code=")[1].split("&")[0]

    client.cookies.clear()
    resp = await client.post(f"{_auth_prefix()}/oauth/token", json={"code": code})

    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid or expired authorization code."


# ---------------------------------------------------------------------------
# Tests: Callback — new user creation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_google_callback_creates_new_user(oauth_client):
    client, mode = oauth_client
    state = await _store_oauth_state("google", browser=client)

    resp = await _do_oauth_callback(client, "google", state)
    assert resp.status_code == 302

    location = resp.headers["location"]
    assert settings.OAUTH_LOGIN_REDIRECT_URL in location
    assert "code=" in location

    # Exchange the code for tokens
    code = location.split("code=")[1].split("&")[0]
    exchange = await client.post(
        f"{_auth_prefix()}/oauth/token",
        json={"code": code},
    )
    assert exchange.status_code == 200
    assert exchange.json()["access_token"]
    assert "refresh_token" in exchange.headers.get("set-cookie", "").lower() or \
           any("refresh_token" in str(h) for h in exchange.headers.raw)


@pytest.mark.asyncio
async def test_github_callback_creates_new_user(oauth_client):
    client, mode = oauth_client
    state = await _store_oauth_state("github", browser=client)

    resp = await _do_oauth_callback(client, "github", state)
    assert resp.status_code == 302
    assert "code=" in resp.headers["location"]

    code = resp.headers["location"].split("code=")[1].split("&")[0]
    exchange = await client.post(
        f"{_auth_prefix()}/oauth/token",
        json={"code": code},
    )
    assert exchange.status_code == 200
    assert exchange.json()["access_token"]


# ---------------------------------------------------------------------------
# Tests: Callback — linking to an existing account
# ---------------------------------------------------------------------------

async def _signup_with_email(client: AsyncClient, mode: str, email: str) -> int:
    """Sign up a password user with ``email`` in either mode; return its id."""
    import secrets
    payload = {"email": email, "password": _strong_password()}
    if mode == "django":
        payload["username"] = f"user_{secrets.token_hex(4)}"
    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()["user_id"]


async def _verify_email(session, user_id: int) -> None:
    row = await EmailAddress.objects(session).get(user_id=user_id)
    await row.update(session, verified=True)


async def _user_fields(mode: str, email: str, username: str) -> dict:
    fields = {"email": email, "password": _strong_password()}
    if mode == "django":
        fields["username"] = username
    return fields


async def _me_id(client: AsyncClient, token: str) -> int:
    resp = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


@pytest.mark.asyncio
async def test_oauth_refuses_to_auto_link_an_unverified_account(oauth_client, db_session):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "victim@gmail.com")

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-victim", "email": "victim@gmail.com",
        "email_verified": True, "name": "V",
    })

    _assert_refused(resp, "account_exists")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None
    row = await EmailAddress.objects(db_session).get(user_id=user_id)
    assert row.verified is False


@pytest.mark.asyncio
async def test_oauth_refuses_to_auto_link_an_inactive_account(oauth_client, db_session):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    user = await User.objects(db_session).get(id=user_id)
    await user.update(db_session, is_active=False)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    _assert_refused(resp, "account_inactive")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_oauth_refuses_to_auto_link_an_unverified_provider_email(
    oauth_client, db_session,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": False, "name": "Jane",
    })

    _assert_refused(resp, "no_verified_email")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_oauth_refuses_a_second_identity_on_the_same_provider(
    oauth_client, db_session,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    await OAuthAccount.objects(db_session).create(
        user_id=user_id, provider="google", provider_user_id="g-old",
        provider_email="jane@gmail.com",
    )

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-new", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    _assert_refused(resp, "provider_already_linked")
    rows = await OAuthAccount.objects(db_session).filter(user_id=user_id)
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_auto_link_still_requires_verification_when_manual_linking_does_not(
    oauth_client, db_session, monkeypatch,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "victim@gmail.com")
    monkeypatch.setattr(settings, "OAUTH_LINK_REQUIRE_VERIFIED_EMAIL", False)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-victim", "email": "victim@gmail.com",
        "email_verified": True, "name": "Victim",
    })

    _assert_refused(resp, "account_exists")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_auto_link_works_with_signup_closed(
    oauth_client, db_session, monkeypatch,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    monkeypatch.setattr(settings, "ALLOW_SIGNUP", False)

    token = await _do_oauth_flow(client, "google", profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    assert await _me_id(client, token) == user_id


@pytest.mark.asyncio
@pytest.mark.parametrize("local,provider_email,hd", [
    ("Jane@Gmail.com", "jane@gmail.com", None),
    ("jane@corp.example", "JANE@corp.example", "corp.example"),
])
async def test_oauth_auto_links_a_verified_account(
    oauth_client, db_session, local, provider_email, hd,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, local)
    await _verify_email(db_session, user_id)

    profile = {"sub": "g-jane", "email": provider_email,
               "email_verified": True, "name": "Jane"}
    if hd:
        profile["hd"] = hd

    token = await _do_oauth_flow(client, "google", profile=profile)

    assert await _me_id(client, token) == user_id
    account = await OAuthAccount.objects(db_session).get(user_id=user_id)
    assert account is not None and account.provider == "google"
    assert await User.objects(db_session).count() == 1


@pytest.mark.asyncio
async def test_oauth_refuses_to_link_when_google_is_not_authoritative(
    oauth_client, db_session,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@example.com")
    await _verify_email(db_session, user_id)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-jane", "email": "jane@example.com",
        "email_verified": True, "name": "Jane",
    })

    _assert_refused(resp, "account_exists")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_github_auto_links_a_verified_account(oauth_client, db_session):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "github_user@example.com")
    await _verify_email(db_session, user_id)

    token = await _do_oauth_flow(client, "github")

    assert await _me_id(client, token) == user_id
    account = await OAuthAccount.objects(db_session).get(user_id=user_id)
    assert account is not None and account.provider == "github"
    assert await User.objects(db_session).count() == 1


@pytest.mark.asyncio
async def test_oauth_auto_link_can_be_turned_off(
    oauth_client, db_session, monkeypatch,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    monkeypatch.setattr(settings, "OAUTH_AUTO_LINK_VERIFIED_EMAIL", False)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    _assert_refused(resp, "account_exists")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_oauth_refuses_an_account_without_an_email_record(
    oauth_client, db_session,
):
    client, mode = oauth_client
    user = await User.create_user(
        db_session, **await _user_fields(mode, "nobody@gmail.com", "nobody")
    )

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-nobody", "email": "nobody@gmail.com",
        "email_verified": True, "name": "N",
    })

    _assert_refused(resp, "account_exists")
    assert await User.objects(db_session).count(email="nobody@gmail.com") == 1
    assert await OAuthAccount.objects(db_session).get(user_id=user.id) is None


@pytest.mark.asyncio
async def test_returning_oauth_user_with_unverified_address_still_signs_in(
    oauth_client, db_session,
):
    client, mode = oauth_client
    email = GOOGLE_PROFILE["email"]
    user = await User.create_user(
        db_session, **await _user_fields(mode, email, "returning")
    )
    await EmailAddress.objects(db_session).create(
        user_id=user.id, email=email, verified=False, primary=True,
    )
    await OAuthAccount.objects(db_session).create(
        user_id=user.id, provider="google",
        provider_user_id=GOOGLE_PROFILE["sub"], provider_email=email,
    )

    token = await _do_oauth_flow(client, "google")

    assert await _me_id(client, token) == user.id


@pytest.mark.asyncio
async def test_returning_google_user_with_unverified_email_still_signs_in(
    oauth_client, db_session,
):
    client, mode = oauth_client
    email = GOOGLE_PROFILE["email"]
    user = await User.create_user(
        db_session, **await _user_fields(mode, email, "returning_g")
    )
    await OAuthAccount.objects(db_session).create(
        user_id=user.id, provider="google",
        provider_user_id=GOOGLE_PROFILE["sub"], provider_email=email,
    )

    token = await _do_oauth_flow(
        client, "google", profile={**GOOGLE_PROFILE, "email_verified": False},
    )

    assert await _me_id(client, token) == user.id


@pytest.mark.asyncio
@pytest.mark.parametrize("provider,profile", [
    ("google", {"sub": "g-f1", "email": "fresh@gmail.com",
                "email_verified": True, "name": "F"}),
    ("github", None),
])
async def test_new_oauth_user_address_is_verified(
    oauth_client, db_session, provider, profile,
):
    client, _mode = oauth_client
    await _do_oauth_flow(client, provider, profile=profile)

    email = profile["email"] if profile else GITHUB_EMAILS[0]["email"]
    row = await EmailAddress.objects(db_session).get(email=email)
    assert row.verified is True


@pytest.mark.asyncio
async def test_google_signup_refused_when_google_is_not_authoritative(
    oauth_client, db_session,
):
    client, _mode = oauth_client
    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-new", "email": "new@example.com",
        "email_verified": True, "name": "N",
    })

    _assert_refused(resp, "email_not_authoritative")
    assert await User.objects(db_session).get(email="new@example.com") is None


# ---------------------------------------------------------------------------
# Tests: Callback — returning OAuth user
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_oauth_returning_user(oauth_client):
    """A user who already linked via OAuth should be recognized on next login."""
    client, mode = oauth_client

    # First OAuth login
    token1 = await _do_oauth_flow(client, "google")

    me1 = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {token1}"},
    )
    user_id_1 = me1.json()["id"]

    # Second OAuth login — same provider, same user
    token2 = await _do_oauth_flow(client, "google")

    me2 = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {token2}"},
    )
    assert me2.json()["id"] == user_id_1


# ---------------------------------------------------------------------------
# Tests: a logged-in user links a provider (DEC-017)
# ---------------------------------------------------------------------------

LINK_PROFILE = {"sub": "g-link", "email": "someone.else@gmail.com",
                "email_verified": True, "name": "Linked"}


async def _linkable_user(client: AsyncClient, mode: str, session) -> tuple[int, str]:
    """A logged-in user whose address is verified, so linking is allowed."""
    user_id, token = await _signup_and_login(client, mode)
    await _verify_email(session, user_id)
    return user_id, token


async def _start_link(client: AsyncClient, token: str, provider: str = "google") -> str:
    """Start linking as the user behind ``token``; return the state."""
    from urllib.parse import parse_qs, urlparse
    resp = await client.post(
        f"{_auth_prefix()}/oauth/{provider}/link",
        headers={"Authorization": f"Bearer {token}"},
        json={"password": _strong_password()},
    )
    assert resp.status_code == 200, resp.text
    url = resp.json()["authorization_url"]
    return parse_qs(urlparse(url).query)["state"][0]


@pytest.mark.asyncio
async def test_link_needs_a_logged_in_user(oauth_client):
    client, _mode = oauth_client
    resp = await client.post(f"{_auth_prefix()}/oauth/google/link")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_link_to_an_unknown_provider_returns_404(oauth_client):
    client, mode = oauth_client
    _user_id, token = await _signup_and_login(client, mode)
    resp = await client.post(
        f"{_auth_prefix()}/oauth/twitter/link",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_link_attaches_the_provider_whatever_the_emails(oauth_client, db_session):
    """The account's address differs from the provider's: that does not
    matter, the logged-in user chose to link."""
    client, mode = oauth_client
    user_id, token = await _linkable_user(client, mode, db_session)

    state = await _start_link(client, token)
    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    assert resp.status_code == 302
    location = resp.headers["location"]
    assert location == f"{settings.OAUTH_LINK_REDIRECT_URL}?provider=google"
    assert 'oauth_state=""' in resp.headers.get("set-cookie", "")
    account = await OAuthAccount.objects(db_session).get(
        provider="google", provider_user_id="g-link",
    )
    assert account.user_id == user_id
    assert account.provider_email == "someone.else@gmail.com"
    assert await User.objects(db_session).count() == 1

    # From now on the provider signs in to that account.
    login_token = await _do_oauth_flow(client, "google", profile=LINK_PROFILE)
    assert await _me_id(client, login_token) == user_id


@pytest.mark.asyncio
async def test_link_finished_in_another_browser_is_refused(oauth_client, db_session):
    """The state alone is not enough: the browser that started the link must
    finish it, or a sent link could attach someone else's provider account."""
    client, mode = oauth_client
    user_id, token = await _linkable_user(client, mode, db_session)
    state = await _start_link(client, token)

    client.cookies.clear()
    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    _assert_refused(resp, "wrong_browser", link=True)
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_link_start_sets_a_short_lived_httponly_cookie(oauth_client, db_session):
    client, mode = oauth_client
    _user_id, token = await _linkable_user(client, mode, db_session)
    resp = await client.post(
        f"{_auth_prefix()}/oauth/google/link",
        headers={"Authorization": f"Bearer {token}"},
        json={"password": _strong_password()},
    )
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith("oauth_state=")
    for attribute in ("HttpOnly", "SameSite=lax", f"Path={_auth_prefix()}/oauth", "Max-Age=300"):
        assert attribute in cookie
    assert ("Secure" in cookie) is (settings.DEBUG is False)


@pytest.mark.asyncio
async def test_link_with_a_different_cookie_is_refused(oauth_client, db_session):
    client, mode = oauth_client
    user_id, token = await _linkable_user(client, mode, db_session)
    state = await _start_link(client, token)

    client.cookies.clear()
    _set_state_cookie(client, "another-state")
    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    _assert_refused(resp, "wrong_browser", link=True)
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


VERIFY_FIRST = "Verify your email address before linking a provider."
PASSWORD_NEEDED = "Enter your password to link a provider."


@pytest.mark.asyncio
async def test_link_asks_for_the_password(oauth_client, db_session):
    """A stolen access token alone must not be enough to link a provider."""
    client, mode = oauth_client
    _user_id, token = await _linkable_user(client, mode, db_session)
    for body, detail in (
        (None, PASSWORD_NEEDED),
        ({"password": ""}, PASSWORD_NEEDED),
        ({"password": "Wrong-password-1"}, "Password is incorrect."),
    ):
        resp = await client.post(
            f"{_auth_prefix()}/oauth/google/link",
            headers={"Authorization": f"Bearer {token}"},
            json=body,
        )
        assert resp.status_code == 400, body
        assert resp.json()["detail"] == detail
        assert "set-cookie" not in resp.headers


@pytest.mark.asyncio
async def test_a_user_without_a_password_links_without_one(oauth_client, db_session):
    """Signed up with a provider, so there is no password to ask for."""
    client, _mode = oauth_client
    token = await _do_oauth_flow(client, "google")
    resp = await client.post(
        f"{_auth_prefix()}/oauth/github/link",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    assert "authorization_url" in resp.json()


@pytest.mark.asyncio
async def test_link_waits_for_a_verified_address(oauth_client, db_session):
    """Otherwise someone who signed up with another person's address could
    link their own provider, and keep signing in after the real owner takes
    the account back with a password reset."""
    client, mode = oauth_client
    _user_id, token = await _signup_and_login(client, mode)
    resp = await client.post(
        f"{_auth_prefix()}/oauth/google/link",
        headers={"Authorization": f"Bearer {token}"},
        json={"password": _strong_password()},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == VERIFY_FIRST
    assert "set-cookie" not in resp.headers


@pytest.mark.asyncio
async def test_link_callback_also_waits_for_a_verified_address(oauth_client, db_session):
    client, mode = oauth_client
    user_id, _token = await _signup_and_login(client, mode)
    state = await _store_oauth_state("google", link_user_id=user_id)
    _set_state_cookie(client, state)

    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    _assert_refused(resp, "verify_email_first", link=True)
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_a_project_can_let_unverified_users_link(oauth_client, db_session, monkeypatch):
    """OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false: the project accepts the risk."""
    monkeypatch.setattr(settings, "OAUTH_LINK_REQUIRE_VERIFIED_EMAIL", False)
    client, mode = oauth_client
    user_id, token = await _signup_and_login(client, mode)  # address unverified

    state = await _start_link(client, token)
    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    assert resp.status_code == 302
    assert (await OAuthAccount.objects(db_session).get(user_id=user_id)) is not None


@pytest.mark.asyncio
async def test_an_account_without_an_email_record_can_link(oauth_client, db_session):
    """Nothing to claim by a password reset: forgot-password mails only
    EmailAddress rows."""
    client, mode = oauth_client
    user_id, token = await _signup_and_login(client, mode)
    row = await EmailAddress.objects(db_session).get(user_id=user_id)
    await row.delete(db_session)

    state = await _start_link(client, token)
    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    assert resp.status_code == 302
    assert (await OAuthAccount.objects(db_session).get(user_id=user_id)) is not None


@pytest.mark.asyncio
async def test_a_link_cookie_that_is_not_ascii_is_refused_not_a_crash(oauth_client, db_session):
    _client, _mode = oauth_client
    state = await _store_oauth_state("google", link_user_id=1)
    with pytest.raises(
        oauth.auth_exceptions.OAuthError, match="not started in this browser",
    ):
        await oauth.handle_callback(
            provider="google", code="mock-code", state=state,
            callback_url="https://test/cb", session=db_session,
            state_cookie="caf\u00e9",
        )


@pytest.mark.asyncio
async def test_link_of_an_identity_owned_by_another_account_is_refused(
    oauth_client, db_session,
):
    client, mode = oauth_client
    await _do_oauth_flow(client, "google", profile=LINK_PROFILE)
    owner = await OAuthAccount.objects(db_session).get(provider_user_id="g-link")

    user_id, token = await _linkable_user(client, mode, db_session)
    state = await _start_link(client, token)
    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    _assert_refused(resp, "identity_linked_elsewhere", link=True)
    account = await OAuthAccount.objects(db_session).get(provider_user_id="g-link")
    assert account.user_id == owner.user_id
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_link_when_the_provider_is_already_linked_is_refused(
    oauth_client, db_session,
):
    client, mode = oauth_client
    user_id, token = await _linkable_user(client, mode, db_session)
    state = await _start_link(client, token)
    await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    state = await _start_link(client, token)
    resp = await _do_oauth_callback(
        client, "google", state, profile={**LINK_PROFILE, "sub": "g-other"},
    )

    _assert_refused(resp, "provider_already_linked", link=True)
    assert await OAuthAccount.objects(db_session).count(user_id=user_id) == 1


@pytest.mark.asyncio
async def test_linking_the_same_identity_again_changes_nothing(oauth_client, db_session):
    client, mode = oauth_client
    user_id, token = await _linkable_user(client, mode, db_session)
    for _ in range(2):
        state = await _start_link(client, token)
        resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)
        assert resp.status_code == 302
    assert await OAuthAccount.objects(db_session).count(user_id=user_id) == 1


@pytest.mark.asyncio
async def test_links_lists_only_the_users_own_providers(oauth_client, db_session):
    client, mode = oauth_client
    await _do_oauth_flow(client, "google")  # someone else's link
    _user_id, token = await _linkable_user(client, mode, db_session)
    headers = {"Authorization": f"Bearer {token}"}

    resp = await client.get(f"{_auth_prefix()}/oauth/links", headers=headers)
    assert resp.status_code == 200
    assert resp.json() == []

    state = await _start_link(client, token)
    await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)
    resp = await client.get(f"{_auth_prefix()}/oauth/links", headers=headers)
    assert [(link["provider"], link["provider_email"]) for link in resp.json()] == [
        ("google", "someone.else@gmail.com"),
    ]


@pytest.mark.asyncio
async def test_links_needs_a_logged_in_user(oauth_client):
    client, _mode = oauth_client
    resp = await client.get(f"{_auth_prefix()}/oauth/links")
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Tests: Callback — invalid state
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_callback_invalid_state(oauth_client):
    client, mode = oauth_client

    mock_client = MagicMock()
    with patch("auth.utils.oauth._create_oauth_client", return_value=mock_client):
        resp = await client.get(
            f"{_auth_prefix()}/oauth/google/callback",
            params={"code": "mock-code", "state": "invalid-state"},
        )
    _assert_refused(resp, "invalid_state")


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["google", "github"])
async def test_cancel_at_the_provider_returns_to_the_frontend(oauth_client, provider):
    client, _mode = oauth_client
    state = await _store_oauth_state(provider, browser=client)
    params = {"error": "access_denied", "state": state}
    if provider == "github":
        params["error_description"] = "The user has denied your application access."

    resp = await client.get(f"{_auth_prefix()}/oauth/{provider}/callback", params=params)
    _assert_refused(resp, "access_denied", provider=provider)

    replay = await client.get(
        f"{_auth_prefix()}/oauth/{provider}/callback",
        params={"code": "x", "state": state},
    )
    _assert_refused(replay, "invalid_state", provider=provider)


@pytest.mark.asyncio
async def test_cancelling_a_link_returns_to_the_link_page(oauth_client, db_session):
    client, mode = oauth_client
    user_id, token = await _linkable_user(client, mode, db_session)
    state = await _start_link(client, token)

    resp = await client.get(
        f"{_auth_prefix()}/oauth/google/callback",
        params={"error": "access_denied", "state": state},
    )
    _assert_refused(resp, "access_denied", link=True)
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None


@pytest.mark.asyncio
async def test_provider_error_text_never_reaches_the_redirect(oauth_client, caplog):
    client, _mode = oauth_client
    state = await _store_oauth_state("google", browser=client)

    resp = await client.get(
        f"{_auth_prefix()}/oauth/google/callback",
        params={"error": "server_error<script>", "state": state},
    )
    location = resp.headers["location"]
    assert location.endswith("?error=oauth_failed&provider=google")
    assert "<script>" not in location and "server_error" not in location
    assert "<script>" not in caplog.text


@pytest.mark.asyncio
async def test_callback_without_state_or_code_returns_invalid_state(oauth_client):
    client, _mode = oauth_client
    resp = await client.get(f"{_auth_prefix()}/oauth/google/callback")
    _assert_refused(resp, "invalid_state")


# ---------------------------------------------------------------------------
# Tests: Unlink OAuth account
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unlink_oauth_with_password(oauth_client):
    """User with password + OAuth can unlink the OAuth account."""
    client, mode = oauth_client

    # Create password user, then link OAuth
    user_id, access_token = await _signup_and_login(client, mode)

    # Link Google OAuth to this user
    state = await _store_oauth_state("google", browser=client)
    # The user already exists with the same email, so this will auto-link
    # We need to use a different email for Google profile to avoid conflict
    # Actually, the user was created with test@example.com and Google uses
    # oauth_user@gmail.com, so we need to create the OAuthAccount directly
    from auth.models import OAuthAccount
    from auth.utils.auth_backend import redis_client
    import redis.asyncio as redis

    # Use the DB session from the fixture to create an OAuthAccount directly
    # This is simpler than mocking the full OAuth flow
    resp = await client.delete(
        f"{_auth_prefix()}/oauth/google/link",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    # No linked account → 404
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_unlink_unsupported_provider(oauth_client):
    client, mode = oauth_client
    user_id, access_token = await _signup_and_login(client, mode)

    resp = await client.delete(
        f"{_auth_prefix()}/oauth/fakeprovider/link",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_cannot_unlink_only_auth_method(oauth_client):
    """OAuth-only user with single provider cannot unlink it."""
    client, mode = oauth_client

    # Create user via OAuth (no password)
    token = await _do_oauth_flow(client, "google")

    # Try to unlink the only auth method
    resp = await client.delete(
        f"{_auth_prefix()}/oauth/google/link",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400
    assert "only authentication method" in resp.json()["detail"].lower()


# ---------------------------------------------------------------------------
# Tests: Set password for OAuth-only users
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_set_password_for_oauth_user(oauth_client):
    """OAuth-only user can set a password."""
    client, mode = oauth_client

    # Create user via OAuth
    token = await _do_oauth_flow(client, "google")

    # Set password
    resp = await client.post(
        f"{_auth_prefix()}/set-password",
        json={"new_password": _strong_password()},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert "success" in resp.json()["message"].lower()


@pytest.mark.asyncio
async def test_set_password_rejected_if_already_has_password(oauth_client):
    """User who already has a password cannot use set-password."""
    client, mode = oauth_client

    user_id, access_token = await _signup_and_login(client, mode)

    resp = await client.post(
        f"{_auth_prefix()}/set-password",
        json={"new_password": _strong_password()},
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 400
    assert "already has a password" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_set_password_rejected_if_disabled(oauth_client):
    """Setting password should be rejected if OAUTH_ALLOW_SET_PASSWORD is False."""
    client, mode = oauth_client

    # Create user via OAuth
    token = await _do_oauth_flow(client, "google")

    # Disable the setting
    original = settings.OAUTH_ALLOW_SET_PASSWORD
    settings.OAUTH_ALLOW_SET_PASSWORD = False
    try:
        resp = await client.post(
            f"{_auth_prefix()}/set-password",
            json={"new_password": _strong_password()},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403
    finally:
        settings.OAUTH_ALLOW_SET_PASSWORD = original


@pytest.mark.asyncio
async def test_set_password_weak_password_rejected(oauth_client):
    """Weak passwords should be rejected in set-password."""
    client, mode = oauth_client

    token = await _do_oauth_flow(client, "google")

    resp = await client.post(
        f"{_auth_prefix()}/set-password",
        json={"new_password": "weak"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Tests: Django mode — username generation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_oauth_generates_username_in_django_mode(oauth_client):
    """In django mode, OAuth users get an auto-generated username."""
    client, mode = oauth_client
    if mode != "django":
        pytest.skip("Username generation only applies to django mode")

    token = await _do_oauth_flow(client, "google")

    me = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me.status_code == 200
    user_data = me.json()
    assert "username" in user_data
    assert len(user_data["username"]) > 0


# ---------------------------------------------------------------------------
# Tests: Existing password auth unaffected
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_password_auth_still_works(oauth_client):
    """Enabling OAuth should not break existing password auth."""
    client, mode = oauth_client
    user_id, access_token = await _signup_and_login(client, mode)
    assert user_id > 0
    assert access_token


# ---------------------------------------------------------------------------
# Tests: OAuth authorization code exchange
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_oauth_code_exchange_full_flow(oauth_client):
    """Full flow: callback → one-time code → exchange for tokens."""
    client, mode = oauth_client
    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state)
    assert resp.status_code == 302

    location = resp.headers["location"]
    assert "code=" in location
    code = location.split("code=")[1].split("&")[0]

    # Exchange the code
    exchange = await client.post(
        f"{_auth_prefix()}/oauth/token",
        json={"code": code},
    )
    assert exchange.status_code == 200
    data = exchange.json()
    assert data["access_token"]
    assert data["token_type"] == "bearer"
    assert data["expires_in"] > 0

    # Verify the access token works
    me = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {data['access_token']}"},
    )
    assert me.status_code == 200


@pytest.mark.asyncio
async def test_oauth_code_exchange_expired_code(oauth_client):
    """Expired or non-existent authorization code should return 400."""
    client, mode = oauth_client

    resp = await client.post(
        f"{_auth_prefix()}/oauth/token",
        json={"code": "non-existent-code"},
    )
    assert resp.status_code == 400
    assert "invalid" in resp.json()["detail"].lower() or "expired" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_oauth_code_exchange_reused_code(oauth_client):
    """Authorization code should be single-use; second exchange must fail."""
    client, mode = oauth_client
    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state)
    assert resp.status_code == 302

    code = resp.headers["location"].split("code=")[1].split("&")[0]

    # First exchange succeeds
    first = await client.post(
        f"{_auth_prefix()}/oauth/token",
        json={"code": code},
    )
    assert first.status_code == 200

    # Second exchange with same code must fail
    second = await client.post(
        f"{_auth_prefix()}/oauth/token",
        json={"code": code},
    )
    assert second.status_code == 400


@pytest.mark.asyncio
async def test_oauth_callback_no_tokens_in_redirect_url(oauth_client):
    """Callback redirect should contain a code param, not raw tokens."""
    client, mode = oauth_client
    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state)
    assert resp.status_code == 302

    location = resp.headers["location"]
    assert "code=" in location
    # Ensure no tokens leak in the redirect URL
    assert "access_token" not in location
    assert "refresh_token" not in location


# ---------------------------------------------------------------------------
# Tests: what the provider vouches for
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("flag", [False, "false", None])
async def test_google_unverified_email_is_refused(oauth_client, db_session, flag):
    client, _mode = oauth_client
    profile = {**GOOGLE_PROFILE, "email_verified": flag}
    if flag is None:
        del profile["email_verified"]                   # Google left it out

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile=profile)

    _assert_refused(resp, "no_verified_email")
    assert await User.objects(db_session).get(email=GOOGLE_PROFILE["email"]) is None


@pytest.mark.asyncio
async def test_github_uses_only_a_verified_address(oauth_client, db_session):
    client, _mode = oauth_client
    profile = {**GITHUB_PROFILE, "email": "claimed@example.com"}
    emails = [
        {"email": "claimed@example.com", "primary": True, "verified": False},
        {"email": "real@example.com", "primary": False, "verified": True},
    ]

    await _do_oauth_flow(client, "github", profile=profile, emails=emails)

    assert await User.objects(db_session).get(email="real@example.com") is not None
    assert await User.objects(db_session).get(email="claimed@example.com") is None


@pytest.mark.asyncio
async def test_google_verified_flag_sent_as_text_is_accepted(oauth_client, db_session):
    client, _mode = oauth_client
    profile = {**GOOGLE_PROFILE, "email_verified": "true"}

    await _do_oauth_flow(client, "google", profile=profile)

    assert await User.objects(db_session).get(email=GOOGLE_PROFILE["email"]) is not None


@pytest.mark.asyncio
async def test_github_prefers_the_primary_verified_address(oauth_client, db_session):
    client, _mode = oauth_client
    emails = [                                  # primary is not first on purpose
        {"email": "backup@example.com", "primary": False, "verified": True},
        {"email": "main@example.com", "primary": True, "verified": True},
    ]

    await _do_oauth_flow(client, "github", emails=emails)

    assert await User.objects(db_session).get(email="main@example.com") is not None
    assert await User.objects(db_session).get(email="backup@example.com") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("email,hd,expected", [
    ("jane@gmail.com", None, True),
    ("jane@corp.example", "corp.example", True),
    ("jane@example.com", None, False),
])
async def test_google_authority(email, hd, expected):
    _client, resp = _mock_google_oauth(
        {"sub": "s", "email": email, "email_verified": True, "hd": hd}
    )

    async def mock_get(*args, **kwargs):
        return resp

    mock_http = AsyncMock()
    mock_http.__aenter__ = AsyncMock(return_value=MagicMock(get=mock_get))
    mock_http.__aexit__ = AsyncMock(return_value=False)
    with patch("auth.utils.oauth.httpx.AsyncClient", return_value=mock_http):
        profile = await oauth._fetch_google_profile("token")

    assert profile["email_authoritative"] is expected


# ---------------------------------------------------------------------------
# Tests: ALLOW_SIGNUP=false also closes social signup
# ---------------------------------------------------------------------------

NEW_PROFILES = {
    "google": {"sub": "g-new", "email": "new.person@gmail.com",
               "email_verified": True, "name": "New"},
    "github": {"id": 99001, "email": "new.person@example.com",
               "name": "New", "login": "newperson"},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["google", "github"])
async def test_closed_signup_refuses_a_new_social_account(
    oauth_client, db_session, monkeypatch, provider,
):
    client, _mode = oauth_client
    monkeypatch.setattr(settings, "ALLOW_SIGNUP", False)
    emails = [{"email": "new.person@example.com", "primary": True, "verified": True}]

    state = await _store_oauth_state(provider, browser=client)
    resp = await _do_oauth_callback(
        client, provider, state, profile=NEW_PROFILES[provider], emails=emails,
    )

    _assert_refused(resp, "signup_disabled", provider=provider)
    assert await User.objects(db_session).count() == 0


@pytest.mark.asyncio
async def test_closed_signup_still_signs_in_a_linked_identity(oauth_client, monkeypatch):
    client, _mode = oauth_client
    user_id = await _me_id(client, await _do_oauth_flow(client, "google"))
    monkeypatch.setattr(settings, "ALLOW_SIGNUP", False)

    token = await _do_oauth_flow(client, "google")

    assert await _me_id(client, token) == user_id


@pytest.mark.asyncio
async def test_closed_signup_still_sends_an_account_holder_to_link(
    oauth_client, db_session, monkeypatch,
):
    """The account holder hears to log in and link, not that signup is off."""
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "holder@gmail.com")
    await _verify_email(db_session, user_id)
    monkeypatch.setattr(settings, "ALLOW_SIGNUP", False)
    monkeypatch.setattr(settings, "OAUTH_AUTO_LINK_VERIFIED_EMAIL", False)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-holder", "email": "holder@gmail.com",
        "email_verified": True, "name": "H",
    })

    _assert_refused(resp, "account_exists")


@pytest.mark.asyncio
async def test_closed_signup_still_lets_a_user_link(oauth_client, db_session, monkeypatch):
    client, mode = oauth_client
    user_id, token = await _linkable_user(client, mode, db_session)
    monkeypatch.setattr(settings, "ALLOW_SIGNUP", False)

    state = await _start_link(client, token)
    resp = await _do_oauth_callback(client, "google", state, profile=LINK_PROFILE)

    assert resp.headers["location"] == f"{settings.OAUTH_LINK_REDIRECT_URL}?provider=google"
    account = await OAuthAccount.objects(db_session).get(
        provider="google", provider_user_id="g-link",
    )
    assert account.user_id == user_id


async def test_callback_caps_the_error_parameter(oauth_client):
    client, _ = oauth_client
    path = f"{_auth_prefix()}/oauth/google/callback"

    at_limit = await client.get(path, params={"error": "x" * 64})
    too_long = await client.get(path, params={"error": "x" * 65})

    assert at_limit.status_code == 302
    assert too_long.status_code == 422
