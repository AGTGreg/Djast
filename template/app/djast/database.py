from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from djast.db.engine import build_engine, prepare_sqlite
from djast.settings import settings


engine = prepare_sqlite(build_engine(
    settings.DATABASES["default"],
    echo=settings.DB_ECHO,
    hide_parameters=not settings.DEBUG,
))
async_session_factory = async_sessionmaker(engine, expire_on_commit=False)


async def _request_session() -> AsyncGenerator[AsyncSession, None]:
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def get_async_session(
    session: Annotated[AsyncSession, Depends(_request_session, scope="function")],
) -> AsyncSession:
    """The request's database session, as a FastAPI dependency.

    Commits when the endpoint returns, before the response is sent, so a
    client never gets a 201 for a row it cannot read yet. Rolls back if the
    endpoint raises. Writes made to it after the response starts are never
    committed: a background task, a streaming body or an endpoint that uses
    `yield` (its body runs after the commit) opens its own session with
    `async_session_factory()`.

    A plain function over the scoped generator, so `Depends(get_async_session)`
    with or without a scope gives every dependency of a request the same
    session. Tests override this function, as before.
    """
    return session
