"""The admin names a column by its attribute, not by its database name."""
import pytest
import pytest_asyncio
from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from admin.utils.crud import create_record, get_record, list_records, update_record
from admin.utils.registry import ModelAdmin
from djast.db.models import Model


class _TestRenamed(Model):
    __tablename__ = "test_renamed"

    kind: Mapped[str] = mapped_column("type", String(20))


class _TestRenamedPk(Model):
    __tablename__ = "test_renamed_pk"

    id: Mapped[int] = mapped_column("item_id", primary_key=True)
    label: Mapped[str] = mapped_column(String(20), default="")


class _RenamedAdmin(ModelAdmin):
    search_fields = ("kind",)


def _entry(model, admin_class=None):
    from admin.registry import AdminSite
    site = AdminSite()
    site.register(model, "TestApp", admin_class)
    return site.get_model_entry("TestApp", model.__name__)


def test_a_renamed_column_is_named_by_its_attribute():
    assert {c.name for c in _TestRenamed.columns_meta()} == {"id", "kind"}
    assert _TestRenamed.get_schema().model_validate(_TestRenamed(id=1, kind="a")).kind == "a"


def test_a_renamed_primary_key_is_named_by_its_attribute():
    assert _entry(_TestRenamedPk).pk_field_names == ("id",)


@pytest.mark.parametrize("name", ["type", "kind"])
def test_exclude_matches_a_renamed_column_by_either_name(name):
    assert {c.name for c in _TestRenamed.columns_meta({name})} == {"id"}


@pytest_asyncio.fixture
async def session(schema, db_session):
    yield db_session
    await db_session.rollback()


async def test_create_update_search_and_order_a_renamed_column(session):
    entry = _entry(_TestRenamed, _RenamedAdmin)
    first = await create_record(session, entry, {"kind": "b"})
    second = await create_record(session, entry, {"kind": "a"})
    assert first["kind"] == "b"

    updated = await update_record(session, entry, str(second["id"]), {"kind": "c"})
    assert updated["kind"] == "c"

    found = await list_records(session, entry, search="c")
    assert [r["id"] for r in found["results"]] == [second["id"]]

    ordered = await list_records(session, entry, ordering="-kind")
    assert [r["kind"] for r in ordered["results"]] == ["c", "b"]


async def test_a_renamed_primary_key_finds_its_record(session):
    entry = _entry(_TestRenamedPk)
    created = await create_record(session, entry, {"label": "x"})
    assert await get_record(session, entry, str(created["id"])) == created
    updated = await update_record(session, entry, str(created["id"]), {"label": "y"})
    assert updated == {"id": created["id"], "label": "y"}
