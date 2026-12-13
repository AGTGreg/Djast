"""Admin bulk delete goes through the session, like a single delete."""
import pytest
import pytest_asyncio
from sqlalchemy import ForeignKey, event, func, select
from sqlalchemy.orm import Mapped, mapped_column, relationship

from admin.utils.crud import bulk_delete_records
from djast.db.models import Model

DELETED: list[int] = []


class _TestOrder(Model):
    __tablename__ = "test_order"

    paid: Mapped[bool] = mapped_column(default=False)
    lines: Mapped[list["_TestOrderLine"]] = relationship(
        cascade="all, delete-orphan"
    )


class _TestOrderLine(Model):
    __tablename__ = "test_order_line"

    order_id: Mapped[int] = mapped_column(ForeignKey("test_order.id"))


@event.listens_for(_TestOrder, "before_delete")
def _refuse_paid(mapper, connection, target):
    if target.paid:
        raise ValueError("A paid order cannot be deleted.")


@event.listens_for(_TestOrder, "after_delete")
def _record_deleted(mapper, connection, target):
    DELETED.append(target.id)


@pytest_asyncio.fixture
async def orders(schema, db_session):
    from admin.registry import AdminSite
    DELETED.clear()
    site = AdminSite()
    site.register(_TestOrder, "TestApp")
    yield site.get_model_entry("TestApp", "_TestOrder"), db_session
    await db_session.rollback()


async def _count(session, model) -> int:
    return await session.scalar(select(func.count()).select_from(model))


async def test_bulk_delete_runs_the_delete_listeners(orders):
    entry, session = orders
    first, second = _TestOrder(), _TestOrder()
    session.add_all([first, second])
    await session.flush()
    ids = [first.id, second.id]
    session.expunge_all()

    assert await bulk_delete_records(session, entry, ids) == 2
    assert sorted(DELETED) == sorted(ids)
    assert await _count(session, _TestOrder) == 0


async def test_bulk_delete_cascades_like_single_delete(orders):
    entry, session = orders
    order = _TestOrder(lines=[_TestOrderLine(), _TestOrderLine()])
    session.add(order)
    await session.flush()
    order_id = order.id
    session.expunge_all()

    assert await bulk_delete_records(session, entry, [order_id]) == 1
    assert await _count(session, _TestOrderLine) == 0


async def test_a_listener_refusal_stops_the_batch(orders):
    entry, session = orders
    unpaid = _TestOrder(lines=[_TestOrderLine()])
    session.add(unpaid)
    await session.flush()
    paid = _TestOrder(paid=True, lines=[_TestOrderLine()])
    session.add(paid)
    await session.flush()
    ids = [unpaid.id, paid.id]
    await session.commit()
    session.expunge_all()

    with pytest.raises(ValueError, match="A paid order cannot be deleted."):
        await bulk_delete_records(session, entry, ids)
    assert DELETED == []
    await session.rollback()
    assert await _count(session, _TestOrder) == 2
