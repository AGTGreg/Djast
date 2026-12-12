"""Column defaults through the admin's create and update paths.

The admin form sends every editable field. An empty field in a nullable
column is sent as null, not ''; an empty text field in a NOT NULL column is
sent as '', and an empty number or JSON field as null. On create, a column
with a default gets that default, whether it is a value or a callable.
"""
import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy import JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from admin.tests.test_registry import _TestServerDefaults
from admin.utils.crud import create_record, update_record
from djast.db.models import Model


def _generated_label() -> str:
    return "generated"


class _TestNullableDefaults(Model):
    __tablename__ = "test_nullable_defaults"

    note: Mapped[str | None] = mapped_column(String(20), default="preset")
    seen: Mapped[str | None] = mapped_column(String(20))


class _TestDefaults(Model):
    __tablename__ = "test_defaults"

    label: Mapped[str] = mapped_column(String(20), default=_generated_label)
    count: Mapped[int] = mapped_column(default=lambda: 3)
    rank: Mapped[int] = mapped_column(default=7)
    data: Mapped[dict] = mapped_column(JSON, default=dict)


DEFAULTS = {"label": "generated", "count": 3, "rank": 7, "data": {}}


def _defaulted(record: dict) -> dict:
    return {name: record[name] for name in DEFAULTS}


@pytest_asyncio.fixture
async def defaults_entry(schema, db_session):
    from admin.registry import AdminSite
    site = AdminSite()
    site.register(_TestDefaults, "TestApp")
    yield site.get_model_entry("TestApp", "_TestDefaults"), db_session
    await db_session.rollback()


async def test_blank_fields_from_the_form_get_the_model_defaults(defaults_entry):
    entry, session = defaults_entry
    blank = {"label": "", "count": None, "rank": None, "data": None}
    created = await create_record(session, entry, blank)
    assert _defaulted(created) == DEFAULTS


async def test_left_out_fields_get_the_model_defaults(defaults_entry):
    entry, session = defaults_entry
    created = await create_record(session, entry, {})
    assert _defaulted(created) == DEFAULTS


async def test_a_given_value_wins_over_the_default(defaults_entry):
    entry, session = defaults_entry
    given = {"label": "mine", "count": 0, "rank": 1, "data": {"a": 1}}
    created = await create_record(session, entry, given)
    assert _defaulted(created) == given


async def test_an_empty_json_string_is_a_value(defaults_entry):
    """Typing "" in the JSON editor sends ''; only null is a blank JSON field."""
    entry, session = defaults_entry
    created = await create_record(session, entry, {"data": ""})
    assert created["data"] == ""


async def test_update_still_refuses_to_clear_a_not_null_column(defaults_entry):
    entry, session = defaults_entry
    created = await create_record(session, entry, {})
    for name in ("count", "rank", "data"):
        with pytest.raises(ValidationError):
            await update_record(
                session, entry, str(created["id"]), {name: None}
            )



async def test_update_saves_emptied_text_as_an_empty_string(defaults_entry):
    entry, session = defaults_entry
    created = await create_record(session, entry, {})
    updated = await update_record(
        session, entry, str(created["id"]), {"label": ""}
    )
    assert updated["label"] == ""


@pytest_asyncio.fixture
async def nullable_defaults_entry(schema, db_session):
    from admin.registry import AdminSite
    site = AdminSite()
    site.register(_TestNullableDefaults, "TestApp")
    yield site.get_model_entry("TestApp", "_TestNullableDefaults"), db_session
    await db_session.rollback()


async def test_null_in_a_nullable_column_gets_its_default_on_create(
    nullable_defaults_entry,
):
    entry, session = nullable_defaults_entry
    created = await create_record(session, entry, {"note": None, "seen": None})
    assert created["note"] == "preset"
    assert created["seen"] is None


async def test_null_clears_a_nullable_column_on_update(nullable_defaults_entry):
    entry, session = nullable_defaults_entry
    created = await create_record(session, entry, {"note": "a", "seen": "b"})
    updated = await update_record(
        session, entry, str(created["id"]), {"note": None, "seen": None}
    )
    assert updated["note"] is None
    assert updated["seen"] is None


@pytest_asyncio.fixture
async def server_defaults_entry(schema, db_session):
    from admin.registry import AdminSite
    site = AdminSite()
    site.register(_TestServerDefaults, "TestApp")
    yield site.get_model_entry("TestApp", "_TestServerDefaults"), db_session
    await db_session.rollback()


async def test_a_server_default_column_with_a_plain_default_saves_what_is_sent(
    server_defaults_entry,
):
    entry, session = server_defaults_entry
    created = await create_record(
        session, entry, {"featured": True, "status": "published"}
    )
    assert (created["featured"], created["status"]) == (True, "published")

    updated = await update_record(
        session, entry, str(created["id"]),
        {"featured": False, "status": "archived"},
    )
    assert (updated["featured"], updated["status"]) == (False, "archived")

    blank = await create_record(session, entry, {"status": ""})
    assert (blank["status"], blank["only_server"]) == ("draft", "x")
