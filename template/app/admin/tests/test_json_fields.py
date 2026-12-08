"""JSON columns through the admin's create and update paths."""
import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy import func, select

from admin.tests.test_registry import _TestJsonDoc
from admin.utils.crud import create_record, update_record


@pytest_asyncio.fixture
async def json_entry(schema, db_session):
    """An admin entry for a model with JSON columns, on a session rolled back before the schema drops."""
    from admin.registry import AdminSite
    site = AdminSite()
    site.register(_TestJsonDoc, "TestApp")
    yield site.get_model_entry("TestApp", "_TestJsonDoc"), db_session
    await db_session.rollback()


async def test_create_stores_a_json_object(json_entry):
    entry, session = json_entry
    created = await create_record(session, entry, {"data": {"en": "Party", "nl": "Feest"}})
    assert created["data"] == {"en": "Party", "nl": "Feest"}
    assert created["extra"] is None


async def test_update_round_trips_nested_json(json_entry):
    entry, session = json_entry
    created = await create_record(session, entry, {"data": {"a": 1}})
    nested = {"labels": [{"en": "One", "nl": "Een"}], "max": 3, "on": True}
    updated = await update_record(session, entry, str(created["id"]), {"data": nested})
    assert updated["data"] == nested


async def test_a_plain_string_is_stored_as_given(json_entry):
    """Content rules belong to the model; the admin stores any JSON value."""
    entry, session = json_entry
    created = await create_record(session, entry, {"data": "just text"})
    assert created["data"] == "just text"


async def test_any_json_value_is_stored(json_entry):
    """A list, a number or a boolean saves like an object, whatever the SQLAlchemy 2.x minor."""
    entry, session = json_entry
    for value in ([1, "two", {"three": 3}], 42, 1.5, True):
        created = await create_record(session, entry, {"data": value})
        assert created["data"] == value
        updated = await update_record(session, entry, str(created["id"]), {"data": [value]})
        assert updated["data"] == [value]


async def test_null_is_rejected_in_a_not_null_json_column(json_entry):
    entry, session = json_entry
    with pytest.raises(ValidationError):
        await create_record(session, entry, {"data": None})
    created = await create_record(session, entry, {"data": {}})
    with pytest.raises(ValidationError):
        await update_record(session, entry, str(created["id"]), {"data": None})


async def test_an_emptied_json_field_reaches_the_model_as_none(json_entry):
    """None, not a SQL expression: a MutableDict column accepts it, and so does
    a model listener that checks `is None`."""
    entry, session = json_entry
    created = await create_record(session, entry, {"data": {}, "tracked": {"a": 1}})
    updated = await update_record(
        session, entry, str(created["id"]), {"data": {}, "tracked": None}
    )
    assert updated["tracked"] is None


async def test_none_as_null_column_stores_sql_null(json_entry):
    """Djast docs, admin.md: declare JSON(none_as_null=True) to store an emptied field as SQL NULL."""
    entry, session = json_entry
    created = await create_record(session, entry, {"data": {}, "cleared": {"a": 1}})
    await update_record(session, entry, str(created["id"]), {"data": {}, "cleared": None})
    sql_nulls = await session.scalar(
        select(func.count()).select_from(_TestJsonDoc).where(_TestJsonDoc.cleared.is_(None))
    )
    assert sql_nulls == 1
