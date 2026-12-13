import pytest
import secrets
from unittest.mock import patch, AsyncMock
from httpx import AsyncClient

import auth.forms
import auth.models
import auth.views
import auth.schemas
from djast.settings import settings

from auth.tests.helpers import (
    auth_prefix as _auth_prefix,
    extract_access_token as _extract_access_token,
    new_user_payload as _new_user_payload,
    strong_password as _strong_password,
)


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------


async def _signup(client: AsyncClient, mode: str) -> tuple[int, dict, dict]:
    """Sign up a user. Returns (user_id, signup_payload, login_form)."""
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    with patch(
        "auth.utils.auth_backend.send_verification_email",
        new_callable=AsyncMock,
    ):
        resp = await client.post(
            f"{_auth_prefix()}/signup", json=signup_payload
        )
    assert resp.status_code == 201, resp.text
    user_id = resp.json()["user_id"]
    return user_id, signup_payload, login_form


# -----------------------------------------------------------------------------
# Test cases
# -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_signup_creates_email_address(auth_client):
    """After signup, an EmailAddress record should exist with verified=False."""
    client, mode, session = auth_client
    user_id, signup_payload, _ = await _signup(client, mode)

    from auth.models import EmailAddress
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )

    expected_email = signup_payload.get("email", "")
    if expected_email:
        assert email_addr is not None
        assert email_addr.email == expected_email
        assert email_addr.verified is False
        assert email_addr.primary is True
    else:
        # Django mode with no email — no EmailAddress row
        assert email_addr is None


@pytest.mark.asyncio
async def test_verification_link_survives_a_login(auth_client):
    """A verification link sent at signup still works after a login."""
    client, mode, session = auth_client
    user_id, _signup_payload, login_form = await _signup(client, mode)

    from auth.models import User, EmailAddress
    from auth.utils.tokens import get_email_verification_token_generator
    user = await User.objects(session).get(id=user_id)
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )
    token = get_email_verification_token_generator().make_token(user, email_addr)

    login = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert login.status_code == 200, login.text

    resp = await client.post(
        f"{_auth_prefix()}/verify-email", json={"token": token}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["message"] == "Email verified successfully."
    await session.refresh(email_addr)
    assert email_addr.verified is True


@pytest.mark.asyncio
async def test_verify_email_success(auth_client):
    """Sign up, create token, POST /verify-email, assert 200 and verified=True."""
    client, mode, session = auth_client
    user_id, signup_payload, _ = await _signup(client, mode)

    from auth.models import User, EmailAddress
    user = await User.objects(session).get(id=user_id)
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )

    if not email_addr:
        pytest.skip("No email address for this user mode")

    from auth.utils.tokens import get_email_verification_token_generator
    token_gen = get_email_verification_token_generator()
    token = token_gen.make_token(user, email_addr)

    resp = await client.post(
        f"{_auth_prefix()}/verify-email",
        json={"token": token},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["message"] == "Email verified successfully."

    # Refresh from DB
    await session.refresh(email_addr)
    assert email_addr.verified is True


@pytest.mark.asyncio
async def test_verify_email_invalid_token(auth_client):
    """POST with garbage token should return 400."""
    client, mode, session = auth_client

    resp = await client.post(
        f"{_auth_prefix()}/verify-email",
        json={"token": "totally-invalid-garbage-token"},
    )
    assert resp.status_code == 400
    assert "Invalid or expired" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_verify_email_expired_token(auth_client):
    """Token that is older than max_age_seconds should fail validation."""
    client, mode, session = auth_client
    user_id, _, _ = await _signup(client, mode)

    from auth.models import User, EmailAddress
    user = await User.objects(session).get(id=user_id)
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )

    if not email_addr:
        pytest.skip("No email address for this user mode")

    from auth.utils.tokens import get_email_verification_token_generator
    token_gen = get_email_verification_token_generator()
    token = token_gen.make_token(user, email_addr)

    # Patch time.time to simulate expiration (90000 seconds ahead, > 86400 max_age)
    import time as time_mod
    real_time = time_mod.time

    with patch("auth.utils.tokens.time.time", return_value=real_time() + 90000):
        resp = await client.post(
            f"{_auth_prefix()}/verify-email",
            json={"token": token},
        )

    assert resp.status_code == 400
    assert "Invalid or expired" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_verify_email_single_use(auth_client):
    """Verifying the same token twice should fail the second time."""
    client, mode, session = auth_client
    user_id, _, _ = await _signup(client, mode)

    from auth.models import User, EmailAddress
    user = await User.objects(session).get(id=user_id)
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )

    if not email_addr:
        pytest.skip("No email address for this user mode")

    from auth.utils.tokens import get_email_verification_token_generator
    token_gen = get_email_verification_token_generator()
    token = token_gen.make_token(user, email_addr)

    # First verification should succeed
    resp1 = await client.post(
        f"{_auth_prefix()}/verify-email",
        json={"token": token},
    )
    assert resp1.status_code == 200

    # Second verification with the same token should fail
    # (email_addr.verified changed, so HMAC no longer matches)
    resp2 = await client.post(
        f"{_auth_prefix()}/verify-email",
        json={"token": token},
    )
    assert resp2.status_code == 400
    assert "Invalid or expired" in resp2.json()["detail"]


@pytest.mark.asyncio
async def test_login_blocked_mandatory_verification(auth_client):
    """With EMAIL_VERIFICATION='mandatory', unverified users cannot login."""
    client, mode, session = auth_client
    _, _, login_form = await _signup(client, mode)

    # Django mode without email has no EmailAddress row — verification gate passes
    from auth.models import EmailAddress
    email_addr = await EmailAddress.objects(session).get(
        user_id=(await client.post(
            f"{_auth_prefix()}/signup",
            json=_new_user_payload(mode, password=_strong_password("b"))[0],
        )).json().get("user_id"),
        primary=True,
    )
    # Use the original user — re-check with the first signup
    old_val = settings.EMAIL_VERIFICATION
    settings.EMAIL_VERIFICATION = "mandatory"
    try:
        resp = await client.post(
            f"{_auth_prefix()}/token",
            data=login_form,
        )
        # If there's an email address, login should be blocked
        from auth.models import EmailAddress as EA
        first_user_email = await EA.objects(session).get(
            user_id=1, primary=True,
        )
        if first_user_email and not first_user_email.verified:
            assert resp.status_code == 403, resp.text
            assert resp.json()["detail"] == "Email verification required."
        else:
            # No email address row — gate passes
            assert resp.status_code == 200
    finally:
        settings.EMAIL_VERIFICATION = old_val


@pytest.mark.asyncio
async def test_login_allowed_optional_verification(auth_client):
    """With EMAIL_VERIFICATION='optional', unverified users can still login."""
    client, mode, session = auth_client

    old_val = settings.EMAIL_VERIFICATION
    settings.EMAIL_VERIFICATION = "optional"
    try:
        _, _, login_form = await _signup(client, mode)
        resp = await client.post(
            f"{_auth_prefix()}/token",
            data=login_form,
        )
        assert resp.status_code == 200, resp.text
        assert "access_token" in resp.json()
    finally:
        settings.EMAIL_VERIFICATION = old_val


@pytest.mark.asyncio
async def test_login_allowed_after_verification(auth_client):
    """With EMAIL_VERIFICATION='mandatory', verified users can login."""
    client, mode, session = auth_client
    user_id, _, login_form = await _signup(client, mode)

    from auth.models import User, EmailAddress
    user = await User.objects(session).get(id=user_id)
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )

    if not email_addr:
        pytest.skip("No email address for this user mode")

    # Verify the email
    from auth.utils.tokens import get_email_verification_token_generator
    token_gen = get_email_verification_token_generator()
    token = token_gen.make_token(user, email_addr)

    verify_resp = await client.post(
        f"{_auth_prefix()}/verify-email",
        json={"token": token},
    )
    assert verify_resp.status_code == 200

    # Now login with mandatory verification should succeed
    old_val = settings.EMAIL_VERIFICATION
    settings.EMAIL_VERIFICATION = "mandatory"
    try:
        resp = await client.post(
            f"{_auth_prefix()}/token",
            data=login_form,
        )
        assert resp.status_code == 200, resp.text
        assert "access_token" in resp.json()
    finally:
        settings.EMAIL_VERIFICATION = old_val


@pytest.mark.asyncio
async def test_resend_verification_requires_auth(auth_client):
    """POST to /resend-verification without auth should return 401 or 403."""
    client, mode, session = auth_client

    resp = await client.post(f"{_auth_prefix()}/resend-verification")
    # Without auth, either 401 (missing bearer) or 403 (CSRF) is acceptable
    assert resp.status_code in (401, 403)


@pytest.mark.asyncio
async def test_resend_verification_already_verified(auth_client):
    """Resending after email is already verified should return 400."""
    client, mode, session = auth_client
    user_id, _, login_form = await _signup(client, mode)

    from auth.models import User, EmailAddress
    user = await User.objects(session).get(id=user_id)
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )

    if not email_addr:
        pytest.skip("No email address for this user mode")

    # Verify the email first
    from auth.utils.tokens import get_email_verification_token_generator
    token_gen = get_email_verification_token_generator()
    token = token_gen.make_token(user, email_addr)

    verify_resp = await client.post(
        f"{_auth_prefix()}/verify-email",
        json={"token": token},
    )
    assert verify_resp.status_code == 200

    # Login to get access token
    login_resp = await client.post(
        f"{_auth_prefix()}/token",
        data=login_form,
    )
    assert login_resp.status_code == 200
    access_token = _extract_access_token(login_resp.json())

    # Try to resend verification
    resp = await client.post(
        f"{_auth_prefix()}/resend-verification",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Email is already verified."


@pytest.mark.asyncio
async def test_resend_verification_cooldown(auth_client):
    """Second resend within the cooldown period returns 429 and sends nothing."""
    client, mode, session = auth_client
    user_id, _, login_form = await _signup(client, mode)

    from auth.models import EmailAddress
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )

    if not email_addr:
        pytest.skip("No email address for this user mode")

    login_resp = await client.post(
        f"{_auth_prefix()}/token",
        data=login_form,
    )
    assert login_resp.status_code == 200
    access_token = _extract_access_token(login_resp.json())
    auth_headers = {"Authorization": f"Bearer {access_token}"}

    # The real cooldown runs; only the email itself is mocked.
    with patch(
        "djast.utils.email.send_template_email",
        new_callable=AsyncMock,
    ) as mock_send:
        resp1 = await client.post(
            f"{_auth_prefix()}/resend-verification",
            headers=auth_headers,
        )
        resp2 = await client.post(
            f"{_auth_prefix()}/resend-verification",
            headers=auth_headers,
        )
    assert resp1.status_code == 200, resp1.text
    assert resp2.status_code == 429
    assert "wait" in resp2.json()["detail"].lower()
    assert mock_send.await_count == 1


@pytest.mark.asyncio
async def test_django_user_no_email_bypasses_verification(auth_client):
    """Django user without email should bypass mandatory verification gate."""
    client, mode, session = auth_client

    if mode != "django":
        pytest.skip("Only applicable to django auth mode")

    # Create a user without email
    unique = secrets.token_hex(6)
    username = f"noemail_{unique}"
    password = _strong_password()
    signup_payload = {"username": username, "password": password}
    login_form = {"username": username, "password": password}

    with patch(
        "auth.utils.auth_backend.send_verification_email",
        new_callable=AsyncMock,
    ):
        resp = await client.post(
            f"{_auth_prefix()}/signup", json=signup_payload
        )
    assert resp.status_code == 201, resp.text
    user_id = resp.json()["user_id"]

    # Confirm no EmailAddress row exists
    from auth.models import EmailAddress
    email_addr = await EmailAddress.objects(session).get(
        user_id=user_id, primary=True,
    )
    assert email_addr is None

    # Login with mandatory verification should succeed (no EmailAddress row)
    old_val = settings.EMAIL_VERIFICATION
    settings.EMAIL_VERIFICATION = "mandatory"
    try:
        resp = await client.post(
            f"{_auth_prefix()}/token",
            data=login_form,
        )
        assert resp.status_code == 200, resp.text
        assert "access_token" in resp.json()
    finally:
        settings.EMAIL_VERIFICATION = old_val


@pytest.mark.asyncio
async def test_resend_verification_answers_a_handled_error_when_the_send_fails(
    auth_client, caplog, monkeypatch,
):
    import logging

    client, mode, _session = auth_client
    user_id, payload, login_form = await _signup(client, mode)
    login = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert login.status_code == 200, login.text
    token = _extract_access_token(login.json())

    secret = "smtp rejected " + payload["email"]
    monkeypatch.setattr(
        "auth.utils.auth_backend.check_email_cooldown", AsyncMock()
    )
    monkeypatch.setattr(
        "djast.utils.email.send_template_email",
        AsyncMock(side_effect=ConnectionError(secret)),
    )

    with caplog.at_level(logging.ERROR):
        resp = await client.post(
            f"{_auth_prefix()}/resend-verification",
            headers={
                "Authorization": f"Bearer {token}",
                "Origin": "http://localhost:5173",
            },
        )

    assert resp.status_code == 503
    assert resp.json()["detail"] == (
        "Could not send the verification email. Try again later."
    )
    assert resp.headers["access-control-allow-origin"] == "http://localhost:5173"
    text = "\n".join(
        r.getMessage() for r in caplog.records
        if r.name == "auth.views" and r.levelno == logging.ERROR
    )
    assert payload["email"] not in caplog.text
    assert f"Verification email for user {user_id} was not sent." in text
    assert "ConnectionError" in text
