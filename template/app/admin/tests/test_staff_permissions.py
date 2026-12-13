"""Staff who are not superusers can read the whole admin and change only the
ordinary fields of their own user record. Superusers can write everything."""
import secrets

import pytest

from djast.settings import settings
from auth.models import EmailAddress, User
from auth.tests.helpers import auth_prefix, new_user_payload, strong_password

_FLAGS = ("is_staff", "is_superuser", "is_active")


def _admin() -> str:
    return f"{settings.APP_PREFIX}/admin"


async def _user(client, mode, session, *, staff=False, superuser=False):
    """Sign up a user with these flags; return ``(user_id, auth headers)``."""
    payload, login_form = new_user_payload(mode, password=strong_password())
    resp = await client.post(f"{auth_prefix()}/signup", json=payload)
    assert resp.status_code == 201, resp.text
    user_id = resp.json()["user_id"]
    user = await User.objects(session).get(id=user_id)
    await user.update(session, is_staff=staff, is_superuser=superuser)
    token = await client.post(f"{auth_prefix()}/token", data=login_form)
    assert token.status_code == 200, token.text
    return user_id, {"Authorization": f"Bearer {token.json()['access_token']}"}


async def _form_body(client, headers, record_id) -> dict:
    """What the admin's edit form posts: every editable field of the record."""
    schema = await client.get(f"{_admin()}/schema/", headers=headers)
    fields = schema.json()["apps"]["Auth"]["models"]["User"]["fields"]
    record = await client.get(f"{_admin()}/Auth/User/{record_id}/", headers=headers)
    assert record.status_code == 200, record.text
    return {f["name"]: record.json()[f["name"]] for f in fields if f["editable"]}


def _ordinary_change(mode) -> dict:
    if mode == "django":
        return {"first_name": "Changed"}
    return {"email": f"changed.{secrets.token_hex(4)}@example.com"}


async def _fresh(session, user_id) -> User:
    session.expire_all()
    return await User.objects(session).get(id=user_id)


async def test_staff_can_read_every_model(auth_client):
    client, mode, session = auth_client
    other_id, _ = await _user(client, mode, session)
    _, headers = await _user(client, mode, session, staff=True)

    schema = await client.get(f"{_admin()}/schema/", headers=headers)
    assert schema.status_code == 200
    assert schema.json()["can_write"] is False
    for path in ("Auth/User/", f"Auth/User/{other_id}/", "Auth/EmailAddress/"):
        resp = await client.get(f"{_admin()}/{path}", headers=headers)
        assert resp.status_code == 200, (path, resp.text)


async def test_schema_says_a_superuser_may_write(auth_client):
    client, mode, session = auth_client
    _, headers = await _user(client, mode, session, staff=True, superuser=True)

    schema = await client.get(f"{_admin()}/schema/", headers=headers)

    assert schema.json()["can_write"] is True


@pytest.mark.parametrize("method,path,body", [
    ("post", "Auth/User/", {"password": "Strong-pass-1!xyz"}),
    ("put", "Auth/User/{other}/", {"is_staff": True}),
    ("delete", "Auth/User/{other}/", None),
    ("post", "Auth/User/bulk-delete/", {"ids": ["{other}"]}),
    ("post", "Auth/User/{other}/set-password/", {"new_password": "Strong-pass-1!xyz"}),
    ("post", "Auth/EmailAddress/", {"user_id": 1, "email": "x@example.com"}),
])
async def test_staff_cannot_write_another_record(auth_client, method, path, body):
    client, mode, session = auth_client
    other_id, _ = await _user(client, mode, session)
    _, headers = await _user(client, mode, session, staff=True)
    path = path.format(other=other_id)
    if body and "ids" in body:
        body = {"ids": [other_id]}

    other = await _fresh(session, other_id)
    assert other is not None
    before = other.password

    kwargs = {"headers": headers} | ({"json": body} if body is not None else {})
    resp = await getattr(client, method)(f"{_admin()}/{path}", **kwargs)

    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"] == "Superuser access required."
    other = await _fresh(session, other_id)
    assert other is not None and other.is_staff is False
    assert other.password == before


async def test_staff_can_change_their_own_ordinary_fields(auth_client):
    client, mode, session = auth_client
    own_id, headers = await _user(client, mode, session, staff=True)
    change = _ordinary_change(mode)
    body = await _form_body(client, headers, own_id) | change

    resp = await client.put(f"{_admin()}/Auth/User/{own_id}/", json=body, headers=headers)

    assert resp.status_code == 200, resp.text
    own = await _fresh(session, own_id)
    for name, value in change.items():
        assert getattr(own, name) == value


@pytest.mark.parametrize("flag", _FLAGS)
async def test_staff_cannot_change_their_own_privilege_flags(auth_client, flag):
    client, mode, session = auth_client
    own_id, headers = await _user(client, mode, session, staff=True)
    body = await _form_body(client, headers, own_id)
    body[flag] = not body[flag]

    resp = await client.put(f"{_admin()}/Auth/User/{own_id}/", json=body, headers=headers)

    assert resp.status_code == 403, resp.text
    own = await _fresh(session, own_id)
    assert [getattr(own, f) for f in _FLAGS] == [True, False, True]


@pytest.mark.parametrize("flag,value", [
    ("is_superuser", 1),
    ("is_superuser", "true"),
    ("is_staff", None),
])
async def test_non_boolean_privilege_flag_values_are_refused(
    auth_client, flag, value,
):
    client, mode, session = auth_client
    own_id, headers = await _user(client, mode, session, staff=True)
    body = await _form_body(client, headers, own_id)
    body[flag] = value

    resp = await client.put(
        f"{_admin()}/Auth/User/{own_id}/", json=body, headers=headers
    )

    assert resp.status_code == 403, resp.text
    own = await _fresh(session, own_id)
    assert [getattr(own, f) for f in _FLAGS] == [True, False, True]


@pytest.mark.parametrize("method,path,body", [
    ("post", "Auth/User/{own}/set-password/", {"new_password": "Strong-pass-1!xyz"}),
    ("delete", "Auth/User/{own}/", None),
])
async def test_staff_cannot_set_their_own_password_or_delete_themselves(
    auth_client, method, path, body,
):
    client, mode, session = auth_client
    own_id, headers = await _user(client, mode, session, staff=True)
    before = (await _fresh(session, own_id)).password

    kwargs = {"headers": headers} | ({"json": body} if body is not None else {})
    resp = await getattr(client, method)(f"{_admin()}/{path.format(own=own_id)}", **kwargs)

    assert resp.status_code == 403, resp.text
    own = await _fresh(session, own_id)
    assert own is not None and own.password == before


async def test_superuser_writes_everywhere(auth_client):
    client, mode, session = auth_client
    other_id, _ = await _user(client, mode, session)
    _, headers = await _user(client, mode, session, staff=True, superuser=True)
    user_url = f"{_admin()}/Auth/User/{other_id}/"

    body = await _form_body(client, headers, other_id) | {"is_staff": True}
    assert (await client.put(user_url, json=body, headers=headers)).status_code == 200
    resp = await client.post(
        f"{user_url}set-password/", json={"new_password": "Strong-pass-1!xyz"}, headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert (await client.delete(user_url, headers=headers)).status_code == 204
    assert await _fresh(session, other_id) is None
