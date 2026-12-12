"""Tests for admin API endpoints."""
from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

import main
from djast.database import get_async_session
from djast.settings import settings

from auth.tests.helpers import (
    auth_prefix as _auth_prefix,
    new_user_payload as _new_user_payload,
    strong_password as _strong_password,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _admin_prefix() -> str:
    return f"{settings.APP_PREFIX}/admin"


async def _create_admin_user(
    client: AsyncClient, mode: str,
) -> tuple[int, str]:
    """Sign up a user, promote to staff, log in, return (user_id, token)."""
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert resp.status_code == 201, resp.text
    user_id = resp.json()["user_id"]

    # Promote to staff via direct DB update
    from auth.models import User
    from djast.database import get_async_session

    # Use the overridden session
    session = client._transport.app.dependency_overrides[get_async_session]()
    user = await User.objects(session).get(id=user_id)
    await user.update(session, is_staff=True, is_superuser=True)

    token_resp = await client.post(
        f"{_auth_prefix()}/token", data=login_form,
    )
    assert token_resp.status_code == 200, token_resp.text
    access_token = token_resp.json()["access_token"]
    return user_id, access_token


async def _create_regular_user(
    client: AsyncClient, mode: str,
) -> tuple[int, str]:
    """Sign up and log in a non-staff user."""
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert resp.status_code == 201, resp.text
    user_id = resp.json()["user_id"]

    token_resp = await client.post(
        f"{_auth_prefix()}/token", data=login_form,
    )
    assert token_resp.status_code == 200, token_resp.text
    access_token = token_resp.json()["access_token"]
    return user_id, access_token


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def admin_client(db_session, schema, auth_mode):
    """App + HTTP client for admin tests. Returns (client, mode)."""
    from djast.rate_limit import limiter
    limiter.enabled = False

    app = main.app
    app.dependency_overrides[get_async_session] = lambda: db_session

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://test"
    ) as c:
        yield c, auth_mode

    app.dependency_overrides.clear()
    await db_session.rollback()


# ---------------------------------------------------------------------------
# Config endpoint (public)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_config_returns_auth_type(admin_client):
    client, mode = admin_client
    resp = await client.get(f"{_admin_prefix()}/config/")
    assert resp.status_code == 200
    assert resp.json()["auth_type"] == mode


# ---------------------------------------------------------------------------
# Admin login endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_admin_login_staff_user_succeeds(admin_client):
    client, mode = admin_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert resp.status_code == 201
    user_id = resp.json()["user_id"]

    # Promote to staff
    from auth.models import User
    from djast.database import get_async_session

    session = client._transport.app.dependency_overrides[get_async_session]()
    user = await User.objects(session).get(id=user_id)
    await user.update(session, is_staff=True)

    resp = await client.post(f"{_admin_prefix()}/login/", data=login_form)
    assert resp.status_code == 200
    assert "access_token" in resp.json()


@pytest.mark.asyncio
async def test_admin_login_non_staff_returns_403(admin_client):
    client, mode = admin_client
    password = _strong_password()
    signup_payload, login_form = _new_user_payload(mode, password=password)

    resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert resp.status_code == 201

    resp = await client.post(f"{_admin_prefix()}/login/", data=login_form)
    assert resp.status_code == 403
    assert resp.json()["detail"] == "Admin access required."


@pytest.mark.asyncio
async def test_admin_login_invalid_credentials_returns_401(admin_client):
    client, mode = admin_client
    if mode == "django":
        login_form = {"username": "nonexistent", "password": "Wrong1234!"}
    else:
        login_form = {"email": "nonexistent@example.com", "password": "Wrong1234!"}

    resp = await client.post(f"{_admin_prefix()}/login/", data=login_form)
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_admin_login_refuses_a_cross_site_browser_post(admin_client):
    client, mode = admin_client
    signup_payload, login_form = _new_user_payload(mode, password=_strong_password())
    resp = await client.post(f"{_auth_prefix()}/signup", json=signup_payload)
    assert resp.status_code == 201

    from auth.models import User
    from djast.database import get_async_session

    session = client._transport.app.dependency_overrides[get_async_session]()
    user = await User.objects(session).get(id=resp.json()["user_id"])
    await user.update(session, is_staff=True)

    resp = await client.post(
        f"{_admin_prefix()}/login/",
        data=login_form,
        headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://elsewhere.example"},
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"] == "Cross-site request refused."


# ---------------------------------------------------------------------------
# Auth gates
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_schema_unauthenticated_returns_401(admin_client):
    client, _ = admin_client
    resp = await client.get(f"{_admin_prefix()}/schema/")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_schema_non_staff_returns_403(admin_client):
    client, mode = admin_client
    _, token = await _create_regular_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/schema/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403


def _gated_admin_routes() -> list[tuple[str, str]]:
    """Every admin route except the public config and login, as (method, path)."""
    from fastapi.routing import APIRoute
    from admin.views import router

    return sorted(
        (method, route.path.format(app="Auth", model="User", record_id=1))
        for route in router.routes
        if isinstance(route, APIRoute)
        and route.path not in ("/config/", "/login/")
        for method in route.methods
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path", _gated_admin_routes())
async def test_every_admin_route_refuses_anonymous_and_non_staff_users(
    admin_client, method, path,
):
    client, mode = admin_client
    url = f"{_admin_prefix()}{path}"

    resp = await client.request(method, url)
    assert resp.status_code == 401, resp.text

    _, token = await _create_regular_user(client, mode)
    resp = await client.request(
        method, url, headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"] == "Admin access required."


# ---------------------------------------------------------------------------
# Schema endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_schema_returns_apps(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/schema/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "apps" in data
    assert "Auth" in data["apps"]
    assert "User" in data["apps"]["Auth"]["models"]


@pytest.mark.asyncio
async def test_schema_user_has_password_change(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/schema/",
        headers={"Authorization": f"Bearer {token}"},
    )
    user_model = resp.json()["apps"]["Auth"]["models"]["User"]
    assert user_model["has_password_change"] is True
    field_names = [f["name"] for f in user_model["fields"]]
    assert "password" not in field_names


# ---------------------------------------------------------------------------
# List endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_returns_paginated(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/Auth/User/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "count" in data
    assert "results" in data
    assert "page" in data
    assert data["page"] == 1
    # At least the admin user exists
    assert data["count"] >= 1


@pytest.mark.asyncio
async def test_list_search(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/Auth/User/?search=nonexistent_xyz",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["count"] == 0


@pytest.mark.asyncio
async def test_list_ordering(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/Auth/User/?ordering=-id",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["count"] >= 1


@pytest.mark.asyncio
async def test_list_ordering_ignores_excluded_fields(admin_client):
    """Ordering by an excluded field (e.g. password) is silently ignored."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/Auth/User/?ordering=password",
        headers={"Authorization": f"Bearer {token}"},
    )
    # Should succeed (200) and not crash — password ordering is silently ignored.
    assert resp.status_code == 200
    assert resp.json()["count"] >= 1


@pytest.mark.asyncio
async def test_list_404_for_unknown_model(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/Fake/Model/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Detail endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_detail_returns_record(admin_client):
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/Auth/User/{user_id}/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == user_id


@pytest.mark.asyncio
async def test_detail_404_for_missing_record(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.get(
        f"{_admin_prefix()}/Auth/User/99999/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Create endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_user_record(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    if mode == "django":
        payload = {
            "username": "newuser",
            "email": "new@example.com",
            "password": _strong_password("new"),
        }
    else:
        payload = {
            "email": "new@example.com",
            "password": _strong_password("new"),
        }

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["id"] is not None


@pytest.mark.asyncio
async def test_create_with_weak_password(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    if mode == "django":
        payload = {"username": "weakuser", "password": "weak"}
    else:
        payload = {"email": "weak@example.com", "password": "weak"}

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_create_user_without_password_returns_422(admin_client):
    """Creating a user model without a password must fail with 422."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    if mode == "django":
        payload = {"username": "nopwuser"}
    else:
        payload = {"email": "nopw@example.com"}

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_create_user_without_identity_field_returns_422(admin_client):
    """Creating a user without username (django) or email (email mode) must fail."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    # Only password — missing the identity field entirely
    payload = {"password": _strong_password("noid")}

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_create_user_with_empty_identity_field_returns_422(admin_client):
    """Creating a user with empty string username/email must fail."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    if mode == "django":
        payload = {"username": "", "password": _strong_password("empty")}
    else:
        payload = {"email": "", "password": _strong_password("empty")}

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_create_user_with_whitespace_identity_field_returns_400(admin_client):
    """Creating a user with whitespace-only username/email must fail."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    if mode == "django":
        payload = {"username": "   ", "password": _strong_password("ws")}
    else:
        payload = {"email": "   ", "password": _strong_password("ws")}

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Update endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_update_record(admin_client):
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)

    # GET current record to build full payload
    detail = await client.get(
        f"{_admin_prefix()}/Auth/User/{user_id}/",
        headers={"Authorization": f"Bearer {token}"},
    )
    payload = detail.json()
    payload["is_active"] = False

    resp = await client.put(
        f"{_admin_prefix()}/Auth/User/{user_id}/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["is_active"] is False


@pytest.mark.asyncio
async def test_update_404_for_missing(admin_client):
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)

    # Use a valid payload shape but non-existent record
    detail = await client.get(
        f"{_admin_prefix()}/Auth/User/{user_id}/",
        headers={"Authorization": f"Bearer {token}"},
    )
    payload = detail.json()

    resp = await client.put(
        f"{_admin_prefix()}/Auth/User/99999/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Delete endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_delete_record(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    # Create a user to delete
    password = _strong_password("del")
    if mode == "django":
        payload = {"username": "delme", "password": password}
    else:
        payload = {"email": "delme@example.com", "password": password}
    create_resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    record_id = create_resp.json()["id"]

    resp = await client.delete(
        f"{_admin_prefix()}/Auth/User/{record_id}/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_delete_404_for_missing(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    resp = await client.delete(
        f"{_admin_prefix()}/Auth/User/99999/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Bulk delete
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_bulk_delete(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    # Create two users to delete
    ids = []
    for i in range(2):
        password = _strong_password(f"bulk{i}")
        if mode == "django":
            payload = {"username": f"bulk{i}", "password": password}
        else:
            payload = {"email": f"bulk{i}@example.com", "password": password}
        r = await client.post(
            f"{_admin_prefix()}/Auth/User/",
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
        )
        ids.append(r.json()["id"])

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/bulk-delete/",
        json={"ids": ids},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["deleted"] == 2


@pytest.mark.asyncio
async def test_bulk_delete_empty_ids_returns_422(admin_client):
    """Empty ids list is rejected by schema validation."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/bulk-delete/",
        json={"ids": []},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Set password
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_set_password_success(admin_client):
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/{user_id}/set-password/",
        json={"new_password": _strong_password("new")},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["message"] == "Password changed successfully."


@pytest.mark.asyncio
async def test_set_password_weak(admin_client):
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/{user_id}/set-password/",
        json={"new_password": "weak"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_set_password_user_not_found(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/99999/set-password/",
        json={"new_password": _strong_password()},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


async def test_set_password_with_an_id_that_is_not_a_number_returns_404(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/abc/set-password/",
        json={"new_password": _strong_password()},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Schema validation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_rejects_invalid_field_type(admin_client):
    """Sending a string where an integer is expected returns 422."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)

    if mode == "django":
        payload = {
            "username": "badtype",
            "password": _strong_password("type"),
            "is_active": "not_a_bool_or_int",
        }
    else:
        payload = {
            "email": "badtype@example.com",
            "password": _strong_password("type"),
            "is_active": "not_a_bool_or_int",
        }

    resp = await client.post(
        f"{_admin_prefix()}/Auth/User/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_update_rejects_invalid_field_type(admin_client):
    """Sending invalid type on PUT returns 422."""
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)

    detail = await client.get(
        f"{_admin_prefix()}/Auth/User/{user_id}/",
        headers={"Authorization": f"Bearer {token}"},
    )
    payload = detail.json()
    payload["is_active"] = "not_a_bool_or_int"

    resp = await client.put(
        f"{_admin_prefix()}/Auth/User/{user_id}/",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Delete errors: refusals are client errors with a message, never a 500
# ---------------------------------------------------------------------------

def _refuse(exc: Exception):
    async def refuse(*_args, **_kwargs):
        raise exc
    return refuse


@pytest.mark.parametrize("endpoint", ["delete", "bulk-delete"])
async def test_delete_refused_by_the_model_returns_400(admin_client, monkeypatch, endpoint):
    import admin.views
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)
    monkeypatch.setattr(admin.views, "delete_record", _refuse(ValueError("Still needed by the order flow.")))
    monkeypatch.setattr(admin.views, "bulk_delete_records", _refuse(ValueError("Still needed by the order flow.")))
    headers = {"Authorization": f"Bearer {token}"}
    if endpoint == "delete":
        resp = await client.delete(f"{_admin_prefix()}/Auth/User/{user_id}/", headers=headers)
    else:
        resp = await client.post(f"{_admin_prefix()}/Auth/User/bulk-delete/", json={"ids": [user_id]}, headers=headers)
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Still needed by the order flow."


@pytest.mark.parametrize("endpoint", ["delete", "bulk-delete"])
async def test_delete_blocked_by_a_reference_returns_409(admin_client, monkeypatch, endpoint):
    import admin.views
    from sqlalchemy.exc import IntegrityError
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)
    blocked = IntegrityError("DELETE ...", {}, Exception("violates foreign key constraint"))
    monkeypatch.setattr(admin.views, "delete_record", _refuse(blocked))
    monkeypatch.setattr(admin.views, "bulk_delete_records", _refuse(blocked))
    headers = {"Authorization": f"Bearer {token}"}
    if endpoint == "delete":
        resp = await client.delete(f"{_admin_prefix()}/Auth/User/{user_id}/", headers=headers)
    else:
        resp = await client.post(f"{_admin_prefix()}/Auth/User/bulk-delete/", json={"ids": [user_id]}, headers=headers)
    assert resp.status_code == 409
    assert resp.json()["detail"] == "This record is still used by other records."


async def test_create_pointing_at_a_missing_record_returns_400(admin_client):
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    resp = await client.post(
        f"{_admin_prefix()}/Auth/EmailAddress/",
        json={"user_id": 99999, "email": "nobody@example.com", "verified": False, "primary": False},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == "A record this one refers to does not exist."


async def test_create_duplicating_a_unique_value_returns_409(admin_client):
    """A real unique clash: the driver's error code must still be recognised."""
    client, mode = admin_client
    _, token = await _create_admin_user(client, mode)
    field = "email" if mode == "email" else "username"
    payload = {field: "dup@example.com", "password": _strong_password()}
    headers = {"Authorization": f"Bearer {token}"}
    first = await client.post(f"{_admin_prefix()}/Auth/User/", json=payload, headers=headers)
    assert first.status_code == 201, first.text
    resp = await client.post(f"{_admin_prefix()}/Auth/User/", json=payload, headers=headers)
    assert resp.status_code == 409
    assert resp.json()["detail"] == "A record with the given values already exists."


class _DriverError(Exception):
    """Stands in for a driver error: asyncpg carries sqlstate, sqlite3 sqlite_errorname."""

    def __init__(self, **codes):
        super().__init__("constraint failed")
        self.__dict__.update(codes)


@pytest.mark.parametrize("endpoint", ["create", "update"])
@pytest.mark.parametrize("codes, status, detail", [
    ({"sqlstate": "23503"}, 400, "A record this one refers to does not exist."),
    ({"sqlite_errorname": "SQLITE_CONSTRAINT_FOREIGNKEY"}, 400, "A record this one refers to does not exist."),
    ({"sqlstate": "23505"}, 409, "A record with the given values already exists."),
    ({"sqlite_errorname": "SQLITE_CONSTRAINT_UNIQUE"}, 409, "A record with the given values already exists."),
    ({"sqlite_errorname": "SQLITE_CONSTRAINT_CHECK"}, 400, "The database refused these values."),
])
async def test_write_refused_by_a_constraint_names_the_cause(admin_client, monkeypatch, endpoint, codes, status, detail):
    import admin.views
    from sqlalchemy.exc import IntegrityError
    client, mode = admin_client
    user_id, token = await _create_admin_user(client, mode)
    refused = IntegrityError("INSERT ...", {}, _DriverError(**codes))
    monkeypatch.setattr(admin.views, "create_record", _refuse(refused))
    monkeypatch.setattr(admin.views, "update_record", _refuse(refused))
    headers = {"Authorization": f"Bearer {token}"}
    if endpoint == "create":
        resp = await client.post(f"{_admin_prefix()}/Auth/EmailAddress/", json={}, headers=headers)
    else:
        resp = await client.put(f"{_admin_prefix()}/Auth/User/{user_id}/", json={}, headers=headers)
    assert resp.status_code == status
    assert resp.json()["detail"] == detail


def test_write_errors_from_a_model_validator_are_json():
    """A ValueError raised in a Pydantic model_validator lands in the error's
    ctx as an exception object, and its input holds Python values (here
    datetimes, as a listener validating a record would see them); the 422
    detail must still be plain JSON."""
    import json
    from datetime import datetime
    from fastapi import HTTPException
    from pydantic import BaseModel, model_validator

    from admin.views import _handle_write_errors

    class Range(BaseModel):
        low: datetime
        high: datetime

        @model_validator(mode="after")
        def _order(self):
            if self.low > self.high:
                raise ValueError("low must not be above high")
            return self

    with pytest.raises(HTTPException) as exc:
        with _handle_write_errors():
            Range(low=datetime(2026, 1, 2), high=datetime(2026, 1, 1))
    assert exc.value.status_code == 422
    assert "low must not be above high" in json.dumps(exc.value.detail)
