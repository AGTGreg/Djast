"""JSON columns through the admin's create and update paths."""
import pytest_asyncio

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
