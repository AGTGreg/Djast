"""get_async_session: one session per request, committed before the response starts.

These tests use the real dependency. Every client fixture overrides it, so
the rest of the suite cannot see when it commits.
"""
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from djast import database
from djast.database import get_async_session


async def _file_db(tmp_path, monkeypatch):
    """A file SQLite database, so a second connection sees only committed rows."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'session.db'}")
    async with engine.begin() as conn:
        await conn.execute(text("CREATE TABLE probe (id INTEGER PRIMARY KEY)"))
    factory = async_sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(database, "async_session_factory", factory)
    return engine, factory


async def test_a_write_is_committed_before_the_response_starts(tmp_path, monkeypatch):
    """A client that gets "201 Created" can read the row straight away."""
    engine, factory = await _file_db(tmp_path, monkeypatch)
    app = FastAPI()

    @app.post("/probe", status_code=201)
    async def write(session: Annotated[AsyncSession, Depends(get_async_session)]):
        await session.execute(text("INSERT INTO probe (id) VALUES (1)"))
        return {}

    rows_at_response_start = []

    async def watching(scope, receive, send):
        async def watched_send(message):
            if message["type"] == "http.response.start":
                async with factory() as other:
                    rows_at_response_start.append(
                        await other.scalar(text("SELECT count(*) FROM probe"))
                    )
            await send(message)

        await app(scope, receive, watched_send)

    async with AsyncClient(transport=ASGITransport(app=watching), base_url="http://test") as client:
        assert (await client.post("/probe")).status_code == 201
    await engine.dispose()

    assert rows_at_response_start == [1]


async def test_a_write_followed_by_a_raise_is_rolled_back(tmp_path, monkeypatch):
    engine, factory = await _file_db(tmp_path, monkeypatch)
    app = FastAPI()

    @app.post("/probe")
    async def write(session: Annotated[AsyncSession, Depends(get_async_session)]):
        await session.execute(text("INSERT INTO probe (id) VALUES (1)"))
        raise HTTPException(status_code=400, detail="refused")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.post("/probe")).status_code == 400
    async with factory() as other:
        rows = await other.scalar(text("SELECT count(*) FROM probe"))
    await engine.dispose()

    assert rows == 0


async def test_every_spelling_shares_one_session_per_request(tmp_path, monkeypatch):
    """Through a sub-dependency (like get_current_user) or with an explicit scope:
    still one session, so an object loaded in one place is saved by the other."""
    engine, _ = await _file_db(tmp_path, monkeypatch)
    app = FastAPI()

    async def through_a_dependency(
        session: Annotated[AsyncSession, Depends(get_async_session)],
    ) -> AsyncSession:
        return session

    @app.get("/sessions")
    async def sessions(
        plain: Annotated[AsyncSession, Depends(get_async_session)],
        nested: Annotated[AsyncSession, Depends(through_a_dependency)],
        function_scope: Annotated[AsyncSession, Depends(get_async_session, scope="function")],
        old_style: AsyncSession = Depends(get_async_session),
    ):
        return {"same": plain is nested is function_scope is old_style}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/sessions")).json() == {"same": True}
    await engine.dispose()
