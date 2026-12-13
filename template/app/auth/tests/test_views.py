import pytest
import pytest_asyncio
import asyncio
import logging
import secrets
from datetime import timedelta
from httpx import AsyncClient, ASGITransport
from sqlalchemy import String, func, inspect, select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column
from ulid import ULID

import auth.exceptions
import auth.forms
import auth.models
import auth.views
import auth.schemas
import auth.utils.auth_backend
import auth.utils.oauth
import main
from djast.db.models import Model
from djast.settings import settings
from djast.utils import timezone as dj_timezone

from auth.tests.helpers import (
    PROTECTED_ENDPOINTS,
    auth_prefix as _auth_prefix,
    extract_access_token as _extract_access_token,
    new_user_payload as _new_user_payload,
    password_of_length as _password_of_length,
    patch_time_ahead as _patch_time_ahead,
    signup_and_login as _signup_and_login,
    strong_password as _strong_password,
)


def _limit_count(limit: str) -> int:
    """Extract the numeric request count from a limit like '5/minute'."""
    return int(limit.split("/", 1)[0].strip())


@pytest_asyncio.fixture
async def csrf_client():
    """Standalone FastAPI app with one route guarded by ``csrf_protect``.

    ``csrf_protect`` is a pure function of the request's cookies and headers —
    it has no coupling to ``main.app``. Testing it against a throwaway app
    avoids mutating the shared ``main.app.routes`` list and keeps these tests
    independent of auth-mode parametrization.
    """
    from fastapi import Depends, FastAPI, Request
    from djast.utils.csrf import csrf_protect

    app = FastAPI()

    @app.post("/protected", dependencies=[Depends(csrf_protect)])
    async def _protected(request: Request):
        return {"ok": True}

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="https://test",
    ) as c:
        yield c


# -----------------------------------------------------------------------------
# Test cases
# -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_signup_success(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    payload, _ = _new_user_payload(mode, password=password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert isinstance(body.get("user_id"), int)


@pytest.mark.asyncio
async def test_signup_disabled_returns_403(auth_client):
    client, mode, _db_session = auth_client

    old = settings.ALLOW_SIGNUP
    settings.ALLOW_SIGNUP = False
    try:
        password = _strong_password()
        payload, _ = _new_user_payload(mode, password=password)
        resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
        assert resp.status_code == 403
        assert resp.json()["detail"] == "User registration is disabled."
    finally:
        settings.ALLOW_SIGNUP = old


@pytest.mark.asyncio
async def test_login_matches_email_in_any_case(auth_client):
    client, mode, _db_session = auth_client
    if mode != "email":
        pytest.skip("the email is the login name only in email mode")
    password = _strong_password()
    email = f"Jane.{secrets.token_hex(4)}@Example.com"
    signup = await client.post(
        f"{_auth_prefix()}/signup", json={"email": email, "password": password}
    )
    assert signup.status_code == 201, signup.text

    resp = await client.post(
        f"{_auth_prefix()}/token",
        data={"email": email.upper(), "password": password},
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_lockout_counts_spellings_of_one_email_together(auth_client):
    """Spacing and case variants reach the same account, so they share one
    failed-login count."""
    client, mode, _db_session = auth_client
    if mode != "email":
        pytest.skip("the email is the login name only in email mode")
    password = _strong_password()
    email = f"lock.{secrets.token_hex(4)}@example.com"
    signup = await client.post(
        f"{_auth_prefix()}/signup", json={"email": email, "password": password}
    )
    assert signup.status_code == 201, signup.text

    attempts = settings.ACCOUNT_LOGIN_MAX_ATTEMPTS
    for i in range(attempts):
        wrong = await client.post(
            f"{_auth_prefix()}/token",
            data={"email": " " * i + email.upper(), "password": "Wrong-pass-1!"},
        )
        assert wrong.status_code == 401, wrong.text

    locked = await client.post(
        f"{_auth_prefix()}/token",
        data={"email": " " * attempts + email, "password": password},
    )
    assert locked.status_code == 429, locked.text


async def test_successful_login_resets_failed_login_count(auth_client, monkeypatch):
    client, mode, _db_session = auth_client
    monkeypatch.setattr(settings, "ACCOUNT_LOGIN_MAX_ATTEMPTS", 2)
    _user_id, login_form = await _signup(client, mode)
    wrong_form = {**login_form, "password": "Wrong-pass-1!"}

    statuses = []
    for form in (wrong_form, login_form, wrong_form, wrong_form):
        resp = await client.post(f"{_auth_prefix()}/token", data=form)
        statuses.append(resp.status_code)
    assert statuses == [401, 200, 401, 401]


@pytest.mark.asyncio
async def test_signup_rejects_same_email_in_other_case(auth_client):
    client, mode, _db_session = auth_client
    if mode != "email":
        pytest.skip("the email is the login name only in email mode")
    email = f"jane.{secrets.token_hex(4)}@example.com"
    first = await client.post(
        f"{_auth_prefix()}/signup",
        json={"email": email, "password": _strong_password()},
    )
    assert first.status_code == 201, first.text

    second = await client.post(
        f"{_auth_prefix()}/signup",
        json={"email": email.upper(), "password": _strong_password()},
    )
    assert second.status_code == 400, second.text
    assert second.json()["detail"] == "This user already exists."


@pytest.mark.asyncio
@pytest.mark.parametrize("spelling", [str, str.upper])
async def test_signup_rejects_an_email_another_account_has(auth_client, spelling):
    client, mode, db_session = auth_client
    email = f"taken.{secrets.token_hex(4)}@example.com"

    def payload(address):
        body = {"email": address, "password": _strong_password()}
        if mode == "django":
            body["username"] = f"user_{secrets.token_hex(4)}"
        return body

    first = await client.post(f"{_auth_prefix()}/signup", json=payload(email))
    assert first.status_code == 201, first.text

    second = await client.post(
        f"{_auth_prefix()}/signup", json=payload(spelling(email)),
    )
    assert second.status_code == 400, second.text
    assert second.json()["detail"] == "This user already exists."
    rows = await auth.models.EmailAddress.objects(db_session).count(email=email)
    assert rows == 1


@pytest.mark.asyncio
async def test_signup_duplicate_returns_400(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    unique = secrets.token_hex(6)

    if mode == "django":
        username = f"dup_{unique}"
        payload = {
            "username": username,
            "email": f"{username}@example.com",
            "password": password,
        }
    else:
        payload = {
            "email": f"dup_{unique}@example.com",
            "password": password,
        }

    first = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert first.status_code == 201, first.text

    second = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert second.status_code == 400
    assert second.json()["detail"] == "This user already exists."


@pytest.mark.asyncio
async def test_login_success_returns_access_and_sets_refresh_cookie(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    body = token_resp.json()
    assert body["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_expired_refresh_tokens_are_deleted_on_login(
    auth_client,
    db_session,
    monkeypatch,
):
    client, mode, _db_session = auth_client

    # Make the cleanup deterministic for tests:
    # - disable per-worker cooldown
    # - reset local last-attempt timestamp
    monkeypatch.setattr(
        auth.utils.auth_backend,
        "_REFRESH_TOKEN_EXPIRED_LOCAL_COOLDOWN_SECONDS",
        0,
        raising=False,
    )
    monkeypatch.setattr(
        auth.utils.auth_backend,
        "_refresh_token_cleanup_last_attempt_monotonic",
        0.0,
        raising=False,
    )

    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(
        f"{_auth_prefix()}/signup",
        json=signup_payload,
    )
    assert signup_resp.status_code == 201, signup_resp.text
    user_id = signup_resp.json()["user_id"]

    # Insert an expired refresh token for this user.
    now = dj_timezone.now()
    expired_key = str(ULID())
    await auth.models.RefreshToken.objects(db_session).create(
        key=expired_key,
        user_id=user_id,
        issued_at=now - timedelta(days=30),
        expires_at=now - timedelta(days=1),
    )
    await db_session.commit()

    # Login triggers maybe_cleanup_expired_refresh_tokens() before issuing
    # new tokens.
    token_resp = await client.post(
        f"{_auth_prefix()}/token",
        data=login_form,
    )
    assert token_resp.status_code == 200, token_resp.text
    body = token_resp.json()

    still_there = await auth.models.RefreshToken.objects(db_session).get(
        key=expired_key
    )
    assert still_there is None
    assert _extract_access_token(body)
    assert "refresh_token" in token_resp.cookies


@pytest.mark.asyncio
async def test_login_response_includes_expires_in(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    body = token_resp.json()
    assert body["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60


@pytest.mark.asyncio
async def test_refresh_response_includes_expires_in(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text

    refresh_resp = await client.post(f"{_auth_prefix()}/refresh")
    assert refresh_resp.status_code == 200, refresh_resp.text
    body = refresh_resp.json()
    assert body["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60


@pytest.mark.asyncio
async def test_login_invalid_credentials_returns_401(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    login_form = dict(login_form)
    login_form["password"] = "WrongPassword123!"

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 401
    assert token_resp.json()["detail"] == "Invalid credentials."


@pytest.mark.asyncio
async def test_login_inactive_user_returns_401(auth_client, db_session):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text
    user_id = signup_resp.json()["user_id"]

    user = await auth.models.User.objects(db_session).get(id=user_id)
    assert user is not None
    user.is_active = False
    await user.save(db_session)
    await db_session.commit()

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 401
    assert token_resp.json()["detail"] == "Invalid credentials."


@pytest.mark.asyncio
async def test_refresh_missing_cookie_returns_400(auth_client):
    client, _mode, _db_session = auth_client
    resp = await client.post(f"{_auth_prefix()}/refresh")
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Refresh token is missing."


@pytest.mark.asyncio
async def test_refresh_success_rotates_refresh_cookie(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    old_refresh = token_resp.cookies.get("refresh_token")
    old_access = _extract_access_token(token_resp.json())

    refresh_resp = await client.post(f"{_auth_prefix()}/refresh")
    assert refresh_resp.status_code == 200, refresh_resp.text
    new_access = _extract_access_token(refresh_resp.json())
    assert new_access
    assert new_access != old_access
    assert "refresh_token" in refresh_resp.cookies
    new_refresh = refresh_resp.cookies.get("refresh_token")
    assert new_refresh
    assert new_refresh != old_refresh


@pytest.mark.asyncio
async def test_refresh_reuse_within_grace_returns_the_replacement(auth_client):
    """If an old refresh token is reused quickly, treat as duplicate not replay."""
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    access_token = _extract_access_token(token_resp.json())
    old_refresh = token_resp.cookies.get("refresh_token")
    assert old_refresh

    # First refresh rotates the refresh token
    refresh_resp = await client.post(f"{_auth_prefix()}/refresh")
    assert refresh_resp.status_code == 200, refresh_resp.text
    new_refresh = refresh_resp.cookies.get("refresh_token")
    assert new_refresh
    assert new_refresh != old_refresh

    # Reuse old refresh token quickly -> should succeed and return the
    # replacement refresh token (idempotent behavior within grace window).
    reused = await client.post(
        f"{_auth_prefix()}/refresh",
        headers={"Cookie": f"refresh_token={old_refresh}"},
    )
    assert reused.status_code == 200, reused.text
    reused_refresh = reused.cookies.get("refresh_token")
    assert reused_refresh == new_refresh

    # Existing access token should still authorize (no global logout).
    me = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me.status_code == 200


@pytest.mark.asyncio
async def test_refresh_concurrent_requests_return_same_replacement(auth_client):
    """Two concurrent refresh calls with the same cookie should not revoke sessions."""
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    old_refresh = token_resp.cookies.get("refresh_token")
    assert old_refresh

    r1, r2 = await asyncio.gather(
        client.post(f"{_auth_prefix()}/refresh", headers={"Cookie": f"refresh_token={old_refresh}"}),
        client.post(f"{_auth_prefix()}/refresh", headers={"Cookie": f"refresh_token={old_refresh}"}),
    )

    assert r1.status_code == 200, r1.text
    assert r2.status_code == 200, r2.text

    n1 = r1.cookies.get("refresh_token")
    n2 = r2.cookies.get("refresh_token")
    assert n1
    assert n2
    assert n1 == n2
    assert n1 != old_refresh


@pytest_asyncio.fixture
async def real_session_client(db_engine, schema, auth_mode, monkeypatch):
    """The real get_async_session (commit on return, rollback on raise), bound
    to the test engine. Every other client fixture overrides it with one
    session that never rolls back, so only this one can see a rollback."""
    from djast import database
    from djast.rate_limit import limiter
    limiter.enabled = False
    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    monkeypatch.setattr(database, "async_session_factory", factory)
    async with AsyncClient(
        transport=ASGITransport(app=main.app), base_url="https://test"
    ) as c:
        yield c, auth_mode, factory


async def _signup(client, mode) -> tuple[int, dict]:
    """Sign up a fresh user. Returns ``(user_id, login_form)``."""
    payload, login_form = _new_user_payload(mode, password=_strong_password())
    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()["user_id"], login_form


async def _login(client, login_form) -> tuple[str, str]:
    """Log in. Returns ``(access_token, refresh_token)``."""
    resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert resp.status_code == 200, resp.text
    return _extract_access_token(resp.json()), resp.cookies.get("refresh_token")


async def _me_status(client, access_token) -> int:
    resp = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    return resp.status_code


async def _refresh(client, refresh_token):
    # An explicit Cookie header: the client's jar only keeps the last login's.
    return await client.post(
        f"{_auth_prefix()}/refresh",
        headers={"Cookie": f"refresh_token={refresh_token}"},
    )


async def _live_refresh_tokens(factory, user_id: int) -> int:
    async with factory() as s:
        return await s.scalar(
            select(func.count())
            .select_from(auth.models.RefreshToken)
            .where(
                auth.models.RefreshToken.user_id == user_id,
                auth.models.RefreshToken.revoked_at.is_(None),
            )
        )


@pytest.mark.asyncio
async def test_refresh_reuse_after_grace_revokes_every_refresh_token(
    real_session_client, monkeypatch, caplog
):
    """A replay outside the grace window revokes every refresh token of that
    user (RFC 9700 4.14.2), and the revocation outlives the 401 response.
    It also blocks the user's access tokens and logs the replay."""
    client, mode, factory = real_session_client
    monkeypatch.setattr(settings, "REFRESH_TOKEN_REUSE_GRACE_SECONDS", 0)

    user_a_id, form_a = await _signup(client, mode)
    access_a1, r1 = await _login(client, form_a)   # device 1
    access_a2, _ = await _login(client, form_a)    # device 2
    user_b_id, form_b = await _signup(client, mode)
    access_b, _ = await _login(client, form_b)

    rotate = await _refresh(client, r1)
    assert rotate.status_code == 200, rotate.text
    r2 = rotate.cookies.get("refresh_token")

    # Advance time so min_iat > token.iat without a real sleep.
    with _patch_time_ahead(seconds=2), caplog.at_level(logging.WARNING):
        replay = await _refresh(client, r1)
        refresh_with_r2 = await _refresh(client, r2)

        assert replay.status_code == 401
        assert refresh_with_r2.status_code == 401      # active token revoked
        assert await _me_status(client, access_a1) == 401
        assert await _me_status(client, access_a2) == 401
        assert await _me_status(client, access_b) == 200

    assert await _live_refresh_tokens(factory, user_a_id) == 0   # device 2 too
    assert await _live_refresh_tokens(factory, user_b_id) == 1   # nobody else
    assert f"Refresh token reuse detected for user {user_a_id}" in caplog.text


@pytest.mark.asyncio
async def test_refresh_race_loser_gets_the_winners_replacement(
    real_session_client,
):
    """Two refreshes race with one token, each in its own session. B read the
    token row before A rotated it and committed, so B's rotation matches no
    row. B must answer with A's replacement, not a 401."""
    client, mode, factory = real_session_client
    _user_id, form = await _signup(client, mode)
    _access, old_refresh = await _login(client, form)
    jti = auth.utils.auth_backend.decode_token(old_refresh, verify_exp=False).jti

    async with factory() as session_b:
        row = await auth.models.RefreshToken.objects(session_b).get(key=jti)
        assert row.used_at is None                  # B has read the row

        winner = await _refresh(client, old_refresh)   # A rotates, commits
        assert winner.status_code == 200, winner.text

        _access_b, refresh_b = await auth.utils.auth_backend.refresh_access_token(
            session_b, old_refresh
        )

    assert refresh_b == winner.cookies.get("refresh_token")


@pytest.mark.asyncio
async def test_refresh_reuse_revocation_survives_a_redis_failure(
    real_session_client, monkeypatch, caplog
):
    """Redis down at the replay: the database revocation is still saved, and
    the failure is logged by type, not by its text."""
    client, mode, factory = real_session_client
    monkeypatch.setattr(settings, "REFRESH_TOKEN_REUSE_GRACE_SECONDS", 0)

    user_a_id, form_a = await _signup(client, mode)
    _, r1 = await _login(client, form_a)
    rotate = await _refresh(client, r1)
    assert rotate.status_code == 200, rotate.text
    r2 = rotate.cookies.get("refresh_token")

    async def _redis_down(*args, **kwargs):
        raise ConnectionError("Redis is down")

    monkeypatch.setattr(
        auth.utils.auth_backend.token_blacklist, "add_all_for_user", _redis_down
    )

    with caplog.at_level(logging.WARNING):
        replay = await _refresh(client, r1)
    refresh_with_r2 = await _refresh(client, r2)

    assert replay.status_code == 500
    assert refresh_with_r2.status_code == 401
    assert await _live_refresh_tokens(factory, user_a_id) == 0
    assert f"Refresh token reuse detected for user {user_a_id}" in caplog.text
    assert "ConnectionError" in caplog.text
    assert "Redis is down" not in caplog.text


@pytest_asyncio.fixture
async def released_session(schema, db_session):
    """db_session, rolled back before the schema is dropped (docs/testing.md:
    on PostgreSQL an open transaction blocks the next test's DROP TABLE)."""
    yield db_session
    await db_session.rollback()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case", ["unknown_user", "wrong_password", "right_password"]
)
async def test_authenticate_user_holds_no_transaction_while_hashing(
    released_session, auth_mode, monkeypatch, case
):
    """The pooled connection is returned before the password hash runs."""
    db_session = released_session
    from auth.utils.hashers import check_password as real_check_password

    password = _strong_password()
    payload, login_form = _new_user_payload(auth_mode, password=password)
    await auth.utils.auth_backend.create_user(
        db_session, auth.schemas.UserCreate(**payload)
    )
    await db_session.commit()

    in_transaction: list[bool] = []

    async def recording_check_password(*args, **kwargs):
        in_transaction.append(db_session.in_transaction())
        return await real_check_password(*args, **kwargs)

    monkeypatch.setattr(
        auth.utils.auth_backend, "check_password", recording_check_password
    )
    monkeypatch.setattr(auth.models, "check_password", recording_check_password)

    username = login_form["username" if auth_mode == "django" else "email"]
    if case == "unknown_user":
        with pytest.raises(auth.exceptions.UserDoesNotExist):
            await auth.utils.auth_backend.authenticate_user(
                db_session, f"nobody_{secrets.token_hex(4)}@example.com", password
            )
    elif case == "wrong_password":
        with pytest.raises(auth.exceptions.InvalidCredentials):
            await auth.utils.auth_backend.authenticate_user(
                db_session, username, _strong_password("wrong")
            )
    else:
        await auth.utils.auth_backend.authenticate_user(
            db_session, username, password
        )

    assert in_transaction
    assert not any(in_transaction)


@pytest.mark.asyncio
async def test_admin_login_refused_for_non_staff_keeps_no_refresh_token(
    real_session_client,
):
    """The login work after the user lookup still rolls back with the
    request: a refused admin login keeps no refresh token or last_login."""
    client, mode, factory = real_session_client
    user_id, login_form = await _signup(client, mode)

    resp = await client.post(f"{settings.APP_PREFIX}/admin/login/", data=login_form)

    assert resp.status_code == 403, resp.text
    assert await _live_refresh_tokens(factory, user_id) == 0
    async with factory() as s:
        user = await s.get(auth.models.User, user_id)
        assert user.last_login is None


@pytest.mark.asyncio
async def test_read_users_me_returns_current_user(auth_client):
    client, mode, _db_session = auth_client
    user_id, access_token = await _signup_and_login(client, mode)

    resp = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["id"] == user_id
    if mode == "django":
        assert "username" in body
    else:
        assert "email" in body


@pytest.mark.asyncio
async def test_invalid_access_token_returns_401(auth_client):
    client, _mode, _db_session = auth_client
    resp = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": "Bearer not-a-valid-jwt"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid credentials."


async def test_refresh_token_rejected_as_bearer(auth_client):
    client, mode, _db_session = auth_client
    _user_id, login_form = await _signup(client, mode)
    _access_token, refresh_token = await _login(client, login_form)

    resp = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {refresh_token}"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid credentials."


async def test_expired_access_token_returns_401(auth_client):
    client, mode, _db_session = auth_client
    user_id, _access_token = await _signup_and_login(client, mode)
    now = int(dj_timezone.now().timestamp())
    expired = auth.utils.auth_backend.encode_token(
        user_id, "access", jti=str(ULID()), exp=now - 60, iat=now - 120,
    )[1]

    resp = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {expired}"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid credentials."


@pytest.mark.parametrize(
    "endpoint",
    PROTECTED_ENDPOINTS,
    ids=lambda e: f"{e.method}_{e.path.strip('/').replace('/', '_')}",
)
@pytest.mark.asyncio
async def test_protected_endpoint_rejects_missing_token(auth_client, endpoint):
    """Every protected endpoint must return 401 when called without auth.

    Guards against wiring regressions: if someone accidentally removes
    ``Depends(get_current_user)`` from an endpoint, it silently becomes
    public. This test fails the moment that happens.
    """
    client, _mode, _db_session = auth_client
    request_kwargs = {}
    if endpoint.body is not None:
        request_kwargs["json"] = endpoint.body

    resp = await client.request(
        endpoint.method,
        f"{_auth_prefix()}{endpoint.path}",
        **request_kwargs,
    )

    assert resp.status_code == 401, (
        f"{endpoint.method} {endpoint.path}: expected 401, got "
        f"{resp.status_code} {resp.text}"
    )


@pytest.mark.asyncio
async def test_change_password_success_and_login_with_new_password(auth_client):
    client, mode, _db_session = auth_client
    old_password = _strong_password("A")
    new_password = _strong_password("B")
    signup_payload, login_form = _new_user_payload(mode, password=old_password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    access_token = _extract_access_token(token_resp.json())

    change_resp = await client.post(
        f"{_auth_prefix()}/change-password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"old_password": old_password, "new_password": new_password},
    )
    assert change_resp.status_code == 200, change_resp.text
    assert change_resp.json()["message"] == "Password changed successfully."

    # Old password should no longer work
    old_login_form = dict(login_form)
    old_login_form["password"] = old_password
    bad_login = await client.post(f"{_auth_prefix()}/token", data=old_login_form)
    assert bad_login.status_code == 401

    # New password should work
    new_login_form = dict(login_form)
    new_login_form["password"] = new_password
    good_login = await client.post(f"{_auth_prefix()}/token", data=new_login_form)
    assert good_login.status_code == 200, good_login.text


@pytest.mark.asyncio
async def test_change_password_wrong_old_password_returns_400(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    access_token = _extract_access_token(token_resp.json())

    change_resp = await client.post(
        f"{_auth_prefix()}/change-password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"old_password": "WrongPassword123!", "new_password": _strong_password("Z")},
    )
    assert change_resp.status_code == 400
    assert change_resp.json()["detail"] == "Old password is incorrect."


async def test_change_password_revokes_old_access_and_refresh_tokens(auth_client):
    client, mode, _db_session = auth_client
    old_password = _strong_password("A")
    signup_payload, login_form = _new_user_payload(mode, password=old_password)
    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text
    access_token, refresh_token = await _login(client, login_form)

    # Advance time so min_iat > token.iat without a real sleep.
    with _patch_time_ahead(seconds=2):
        change_resp = await client.post(
            f"{_auth_prefix()}/change-password",
            headers={"Authorization": f"Bearer {access_token}"},
            json={"old_password": old_password, "new_password": _strong_password("B")},
        )
        assert change_resp.status_code == 200, change_resp.text

        assert await _me_status(client, access_token) == 401
        assert (await _refresh(client, refresh_token)).status_code == 401


@pytest.mark.asyncio
async def test_logout_revoke_blacklists_current_access_token(auth_client):
    client, mode, _db_session = auth_client
    _user_id, access_token = await _signup_and_login(client, mode)

    revoke_resp = await client.post(
        f"{_auth_prefix()}/logout",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert revoke_resp.status_code == 204

    # Token should no longer authorize requests
    me_resp = await client.get(
        f"{_auth_prefix()}/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me_resp.status_code == 401


@pytest.mark.asyncio
async def test_logout_with_stale_refresh_cookie_revokes_replacement_refresh_token(
    auth_client,
    db_session,
):
    """If client presents a rotated (stale) refresh cookie, logout should still
    revoke the *current* replacement refresh token.
    """
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    access_token = _extract_access_token(token_resp.json())
    old_refresh = token_resp.cookies.get("refresh_token")
    assert old_refresh

    # Rotate once, producing a replacement refresh cookie.
    refresh_resp = await client.post(f"{_auth_prefix()}/refresh")
    assert refresh_resp.status_code == 200, refresh_resp.text
    new_refresh = refresh_resp.cookies.get("refresh_token")
    assert new_refresh
    assert new_refresh != old_refresh

    old_refresh_data = auth.utils.auth_backend.decode_token(old_refresh, verify_exp=False)
    new_refresh_data = auth.utils.auth_backend.decode_token(new_refresh, verify_exp=False)

    old_row = await auth.models.RefreshToken.objects(db_session).get(key=old_refresh_data.jti)
    assert old_row is not None
    assert old_row.used_at is not None
    assert old_row.replaced_by_key == new_refresh_data.jti

    new_row = await auth.models.RefreshToken.objects(db_session).get(key=new_refresh_data.jti)
    assert new_row is not None
    assert new_row.revoked_at is None

    # Simulate a stale cookie at logout time.
    revoke_resp = await client.post(
        f"{_auth_prefix()}/logout",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Cookie": f"refresh_token={old_refresh}",
        },
    )
    assert revoke_resp.status_code == 204, revoke_resp.text

    # Replacement token should now be revoked.
    new_row = await auth.models.RefreshToken.objects(db_session).get(key=new_refresh_data.jti)
    assert new_row is not None
    assert new_row.revoked_at is not None

    # And refresh with the replacement cookie should fail.
    refresh_after_logout = await client.post(
        f"{_auth_prefix()}/refresh",
        headers={"Cookie": f"refresh_token={new_refresh}"},
    )
    assert refresh_after_logout.status_code == 401
    assert refresh_after_logout.json()["detail"] == "Invalid credentials."


@pytest.mark.asyncio
async def test_redis_outage_does_not_500_access_token_validation(
    auth_client,
    monkeypatch,
):
    """If Redis is unavailable during blacklist checks, we should not 500.

    Default policy is fail-closed via settings.FALLBACK_IS_BLACKLISTED.
    """
    client, mode, _db_session = auth_client
    _user_id, access_token = await _signup_and_login(client, mode)

    old_fallback = settings.FALLBACK_IS_BLACKLISTED
    settings.FALLBACK_IS_BLACKLISTED = True
    try:
        async def _boom(*_args, **_kwargs):
            raise RuntimeError("redis down")

        # Blacklist checks should not bubble exceptions.
        monkeypatch.setattr(auth.utils.auth_backend.redis_client, "get", _boom)

        me = await client.get(
            f"{_auth_prefix()}/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me.status_code == 401
        assert me.json()["detail"] == "Invalid credentials."
    finally:
        settings.FALLBACK_IS_BLACKLISTED = old_fallback


@pytest.mark.asyncio
async def test_redis_outage_fail_open_allows_access_when_configured(
    auth_client,
    monkeypatch,
):
    """If Redis is unavailable during blacklist checks, we should not 500.

    When configured to fail-open, authenticated requests should still succeed.
    """
    client, mode, _db_session = auth_client
    _user_id, access_token = await _signup_and_login(client, mode)

    old_fallback = settings.FALLBACK_IS_BLACKLISTED
    settings.FALLBACK_IS_BLACKLISTED = False
    try:
        async def _boom(*_args, **_kwargs):
            raise RuntimeError("redis down")

        monkeypatch.setattr(auth.utils.auth_backend.redis_client, "get", _boom)

        me = await client.get(
            f"{_auth_prefix()}/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me.status_code == 200, me.text
    finally:
        settings.FALLBACK_IS_BLACKLISTED = old_fallback


@pytest.mark.asyncio
async def test_logout_current_device_keeps_other_device_logged_in(auth_client):
    """If user logs out on device A, device B remains valid."""
    client, mode, _db_session = auth_client

    password = _strong_password()
    unique = secrets.token_hex(6)
    if mode == "django":
        username = f"multi_{unique}"
        signup_payload = {"username": username, "email": f"{username}@example.com", "password": password}
        login_form = {"username": username, "password": password}
    else:
        email = f"multi_{unique}@example.com"
        signup_payload = {"email": email, "password": password}
        login_form = {"email": email, "password": password}

    # Create user once
    signup = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup.status_code == 201, signup.text

    app = main.app
    transport_a = ASGITransport(app=app)
    transport_b = ASGITransport(app=app)
    async with AsyncClient(transport=transport_a, base_url="https://test") as device_a, \
        AsyncClient(transport=transport_b, base_url="https://test") as device_b:
        # Login from both devices
        token_a = await device_a.post(f"{_auth_prefix()}/token", data=login_form)
        assert token_a.status_code == 200, token_a.text
        access_a = _extract_access_token(token_a.json())
        assert token_a.cookies.get("refresh_token")

        token_b = await device_b.post(f"{_auth_prefix()}/token", data=login_form)
        assert token_b.status_code == 200, token_b.text
        access_b = _extract_access_token(token_b.json())
        assert token_b.cookies.get("refresh_token")

        # Device A logs out (revoke current token + refresh token)
        revoke = await device_a.post(
            f"{_auth_prefix()}/logout",
            headers={"Authorization": f"Bearer {access_a}"},
        )
        assert revoke.status_code == 204

        # Device A access should be invalid
        me_a = await device_a.get(
            f"{_auth_prefix()}/users/me",
            headers={"Authorization": f"Bearer {access_a}"},
        )
        assert me_a.status_code == 401

        # Device B should still be valid
        me_b = await device_b.get(
            f"{_auth_prefix()}/users/me",
            headers={"Authorization": f"Bearer {access_b}"},
        )
        assert me_b.status_code == 200, me_b.text


@pytest.mark.asyncio
async def test_logout_all_devices_revokes_both_devices(auth_client):
    """Logout-all should revoke tokens across device A and B."""
    client, mode, _db_session = auth_client

    password = _strong_password()
    unique = secrets.token_hex(6)
    if mode == "django":
        username = f"multi2_{unique}"
        signup_payload = {"username": username, "email": f"{username}@example.com", "password": password}
        login_form = {"username": username, "password": password}
    else:
        email = f"multi2_{unique}@example.com"
        signup_payload = {"email": email, "password": password}
        login_form = {"email": email, "password": password}

    signup = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup.status_code == 201, signup.text

    app = main.app
    transport_a = ASGITransport(app=app)
    transport_b = ASGITransport(app=app)
    async with AsyncClient(transport=transport_a, base_url="https://test") as device_a, \
        AsyncClient(transport=transport_b, base_url="https://test") as device_b:
        token_a = await device_a.post(f"{_auth_prefix()}/token", data=login_form)
        assert token_a.status_code == 200, token_a.text
        access_a = _extract_access_token(token_a.json())

        token_b = await device_b.post(f"{_auth_prefix()}/token", data=login_form)
        assert token_b.status_code == 200, token_b.text
        access_b = _extract_access_token(token_b.json())
        refresh_b = token_b.cookies.get("refresh_token")
        assert refresh_b

        # Advance time so min_iat will be strictly greater than both token
        # iat values, without a real sleep that causes flaky Redis failures.
        with _patch_time_ahead(seconds=2):
            revoke_all = await device_a.post(
                f"{_auth_prefix()}/logout-all",
                headers={"Authorization": f"Bearer {access_a}"},
            )
            assert revoke_all.status_code == 204

            # Neither device should have access now
            me_a = await device_a.get(
                f"{_auth_prefix()}/users/me",
                headers={"Authorization": f"Bearer {access_a}"},
            )
            assert me_a.status_code == 401

            me_b = await device_b.get(
                f"{_auth_prefix()}/users/me",
                headers={"Authorization": f"Bearer {access_b}"},
            )
            assert me_b.status_code == 401

            # And refresh should also fail from device B
            refresh_resp = await device_b.post(
                f"{_auth_prefix()}/refresh",
                headers={"Cookie": f"refresh_token={refresh_b}"},
            )
            assert refresh_resp.status_code == 401
            assert refresh_resp.json()["detail"] == "Invalid credentials."


@pytest.mark.asyncio
async def test_logout_all_devices_blacklists_access_token(auth_client):
    client, mode, _db_session = auth_client
    _user_id, access_token = await _signup_and_login(client, mode)

    # Advance time so min_iat > token.iat without a real sleep.
    with _patch_time_ahead(seconds=2):
        resp = await client.post(
            f"{_auth_prefix()}/logout-all",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert resp.status_code == 204

        me_resp = await client.get(
            f"{_auth_prefix()}/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me_resp.status_code == 401


@pytest.mark.asyncio
async def test_deactivate_account_disables_login_and_token(auth_client):
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    signup_resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert signup_resp.status_code == 201, signup_resp.text

    token_resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert token_resp.status_code == 200, token_resp.text
    access_token = _extract_access_token(token_resp.json())

    # Advance time so min_iat > token.iat without a real sleep.
    with _patch_time_ahead(seconds=2):
        deactivate_resp = await client.post(
            f"{_auth_prefix()}/deactivate",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert deactivate_resp.status_code == 204

        # Using the old token should fail
        me_resp = await client.get(
            f"{_auth_prefix()}/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me_resp.status_code == 401

        # Logging in again should fail due to inactive user
        token_again = await client.post(f"{_auth_prefix()}/token", data=login_form)
        assert token_again.status_code == 401
    assert token_again.json()["detail"] == "Invalid credentials."


@pytest.mark.asyncio
async def test_signup_weak_password_returns_400(auth_client):
    client, mode, _db_session = auth_client
    weak_password = "weak"
    payload, _login_form = _new_user_payload(mode, password=weak_password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Password is too weak."


@pytest.mark.asyncio
async def test_signup_password_max_length_100_is_allowed(auth_client):
    client, mode, _db_session = auth_client
    password = _password_of_length(100)
    payload, _login_form = _new_user_payload(mode, password=password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
async def test_signup_password_length_101_is_rejected(auth_client):
    client, mode, _db_session = auth_client
    password = _password_of_length(101)
    payload, _login_form = _new_user_payload(mode, password=password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    # Pydantic max_length=100 rejects before the regex validator runs.
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Tests: CSRF double-submit cookie (opt-in per endpoint)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_csrf_protect_rejects_missing_header(csrf_client):
    """csrf_protect returns 403 when the X-CSRF-Token header is missing."""
    from djast.utils.csrf import generate_csrf_token

    csrf_token = generate_csrf_token()

    resp = await csrf_client.post(
        "/protected",
        headers={"Cookie": f"{settings.CSRF_COOKIE_NAME}={csrf_token}"},
    )
    assert resp.status_code == 403
    assert "csrf" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_csrf_protect_rejects_wrong_token(csrf_client):
    """csrf_protect returns 403 when the header doesn't match the cookie."""
    from djast.utils.csrf import generate_csrf_token

    csrf_token = generate_csrf_token()

    resp = await csrf_client.post(
        "/protected",
        headers={
            "Cookie": f"{settings.CSRF_COOKIE_NAME}={csrf_token}",
            settings.CSRF_HEADER_NAME: "wrong-csrf-token-value",
        },
    )
    assert resp.status_code == 403
    assert "csrf" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_csrf_protect_succeeds_with_correct_token(csrf_client):
    """csrf_protect passes through when header matches cookie."""
    from djast.utils.csrf import generate_csrf_token

    csrf_token = generate_csrf_token()

    resp = await csrf_client.post(
        "/protected",
        headers={
            "Cookie": f"{settings.CSRF_COOKIE_NAME}={csrf_token}",
            settings.CSRF_HEADER_NAME: csrf_token,
        },
    )
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_csrf_cookie_reaches_a_protected_endpoint_outside_auth():
    """The cookie set under /auth reaches a protected endpoint elsewhere."""
    from fastapi import Depends, FastAPI, Response
    from djast.utils.csrf import (
        csrf_protect, delete_csrf_cookie, set_csrf_cookie,
    )

    app = FastAPI()
    prefix = settings.APP_PREFIX

    @app.post(f"{prefix}/auth/issue")
    async def _issue(response: Response):
        set_csrf_cookie(response, "tok")
        return {"ok": True}

    @app.post(f"{prefix}/my-endpoint", dependencies=[Depends(csrf_protect)])
    async def _protected():
        return {"ok": True}

    @app.post(f"{prefix}/auth/clear")
    async def _clear(response: Response):
        delete_csrf_cookie(response)
        return {"ok": True}

    headers = {settings.CSRF_HEADER_NAME: "tok"}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://test"
    ) as client:
        issued = await client.post(f"{prefix}/auth/issue")
        resp = await client.post(f"{prefix}/my-endpoint", headers=headers)
        assert resp.status_code == 200, resp.text
        assert "Path=/;" in issued.headers["set-cookie"]

        await client.post(f"{prefix}/auth/clear")
        resp = await client.post(f"{prefix}/my-endpoint", headers=headers)
        assert resp.status_code == 403
        assert resp.json()["detail"] == "CSRF token missing."


@pytest.mark.asyncio
async def test_endpoints_without_csrf_dependency_are_not_checked(auth_client):
    """Endpoints without csrf_protect dependency should not require CSRF tokens."""
    client, mode, _db_session = auth_client
    _user_id, access_token = await _signup_and_login(client, mode)

    # change-password does NOT have csrf_protect dependency, so no CSRF header needed
    resp = await client.post(
        f"{_auth_prefix()}/change-password",
        json={"old_password": _strong_password(), "new_password": _strong_password("new")},
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 200



# ---------------------------------------------------------------------------
# Tests: Lockout fail-open configuration
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_lockout_fail_open_allows_login_when_redis_down(
    auth_client,
    monkeypatch,
):
    """With ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN=True, login works even if Redis is down."""
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    await client.post(f"{_auth_prefix()}/signup", json=signup_payload)

    old_fail_open = settings.ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN
    settings.ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN = True
    try:
        async def _boom(*_args, **_kwargs):
            raise RuntimeError("redis down")

        # Mock only the lockout check functions, not the full redis client
        monkeypatch.setattr(
            auth.utils.auth_backend.redis_client, "get", _boom
        )
        monkeypatch.setattr(
            auth.utils.auth_backend.redis_client, "incr", _boom
        )
        monkeypatch.setattr(
            auth.utils.auth_backend.redis_client, "expire", _boom
        )

        resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
        assert resp.status_code == 200, resp.text
    finally:
        settings.ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN = old_fail_open


@pytest.mark.asyncio
async def test_lockout_fail_closed_blocks_login_when_redis_down(
    auth_client,
    monkeypatch,
):
    """With ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN=False, login fails if Redis is down."""
    client, mode, _db_session = auth_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    await client.post(f"{_auth_prefix()}/signup", json=signup_payload)

    old_fail_open = settings.ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN
    settings.ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN = False
    try:
        async def _boom(*_args, **_kwargs):
            raise RuntimeError("redis down")

        monkeypatch.setattr(
            auth.utils.auth_backend.redis_client, "get", _boom
        )

        resp = await client.post(f"{_auth_prefix()}/token", data=login_form)
        assert resp.status_code == 429, resp.text
    finally:
        settings.ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN = old_fail_open


# ---------------------------------------------------------------------------
# Tests: Username validation (Django mode only)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_signup_django_username_with_invalid_chars_rejected(auth_client):
    """Username containing invalid characters should be rejected in django mode."""
    client, mode, _db_session = auth_client
    if mode != "django":
        pytest.skip("Username validation only applies to django mode")

    payload = {
        "username": "user name with spaces!",
        "email": "invalid_chars@example.com",
        "password": _strong_password(),
    }
    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_signup_django_empty_username_rejected(auth_client):
    """Empty username should be rejected in django mode."""
    client, mode, _db_session = auth_client
    if mode != "django":
        pytest.skip("Username validation only applies to django mode")

    payload = {
        "username": "",
        "email": "empty_user@example.com",
        "password": _strong_password(),
    }
    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_signup_django_valid_username_accepted(auth_client):
    """Usernames with allowed characters (alphanumeric, dots, @, +, -) should work."""
    client, mode, _db_session = auth_client
    if mode != "django":
        pytest.skip("Username validation only applies to django mode")

    payload = {
        "username": "valid.user-name_123@+test",
        "email": "valid_user@example.com",
        "password": _strong_password(),
    }
    resp = await client.post(f"{_auth_prefix()}/signup", json=payload)
    assert resp.status_code == 201, resp.text


async def test_login_name_longer_than_its_column_writes_no_redis_key(auth_client):
    """No account can hold a login name longer than its column, so such a
    login is refused before the failed-login count writes to Redis."""
    client, mode, _db_session = auth_client
    User = auth.models.User
    limit = inspect(User).columns[User.USERNAME_FIELD].type.length
    field = "email" if mode == "email" else "username"
    backend = auth.utils.auth_backend

    async def attempt_keys(name: str) -> list:
        await backend.redis_client.flushdb()
        resp = await client.post(
            f"{_auth_prefix()}/token", data={field: name, "password": "Wrong-pass-1!"}
        )
        assert resp.status_code == 401, resp.text
        return await backend.redis_client.keys(f"{backend._LOGIN_ATTEMPT_PREFIX}*")

    assert len(await attempt_keys("a" * limit)) == 1
    assert await attempt_keys("a" * (limit + 1)) == []


class _RenamedLoginColumn(Model):
    __tablename__ = "test_renamed_login_column"
    USERNAME_FIELD = "login"

    login: Mapped[str] = mapped_column("login_name", String(40))


def test_login_name_limit_reads_a_column_stored_under_another_name():
    """A login field may map to a column with a different database name."""
    backend = auth.utils.auth_backend
    assert backend._max_login_name_length(_RenamedLoginColumn) == 40
