"""SQLite app and test engines enforce foreign keys and keep savepoints
inside the transaction; the migrations engine does neither."""
import os
import subprocess
import sys

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from djast.db.engine import build_engine, prepare_sqlite
from djast.settings import ROOT_DIR


def _sqlite(tmp_path):
    return {"ENGINE": "sqlite", "NAME": str(tmp_path / "t.db")}


async def test_sqlite_refuses_an_orphan_row_and_cascades_a_delete(tmp_path):
    engine = prepare_sqlite(build_engine(_sqlite(tmp_path)))
    try:
        async with engine.begin() as conn:
            await conn.exec_driver_sql("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
            await conn.exec_driver_sql(
                "CREATE TABLE child (id INTEGER PRIMARY KEY, "
                "pid INTEGER REFERENCES parent(id) ON DELETE CASCADE)"
            )
        with pytest.raises(IntegrityError) as excinfo:
            async with engine.begin() as conn:
                await conn.exec_driver_sql("INSERT INTO child (pid) VALUES (99)")
        assert excinfo.value.orig.sqlite_errorname == "SQLITE_CONSTRAINT_FOREIGNKEY"

        async with engine.begin() as conn:
            await conn.exec_driver_sql("INSERT INTO parent (id) VALUES (1)")
            await conn.exec_driver_sql("INSERT INTO child (pid) VALUES (1)")
            await conn.exec_driver_sql("DELETE FROM parent WHERE id = 1")
            count = (await conn.exec_driver_sql("SELECT count(*) FROM child")).scalar()
        assert count == 0
    finally:
        await engine.dispose()


async def test_migrations_engine_keeps_foreign_keys_off(tmp_path):
    engine = build_engine(_sqlite(tmp_path))
    try:
        async with engine.connect() as conn:
            assert (await conn.exec_driver_sql("PRAGMA foreign_keys")).scalar() == 0
    finally:
        await engine.dispose()


def test_the_app_engine_enforces_foreign_keys_on_sqlite(tmp_path):
    code = (
        "import asyncio\n"
        "from djast.database import engine\n"
        "async def main():\n"
        "    async with engine.connect() as conn:\n"
        "        print((await conn.exec_driver_sql('PRAGMA foreign_keys')).scalar())\n"
        "    await engine.dispose()\n"
        "asyncio.run(main())\n"
    )
    env = {**os.environ, "DB_ENGINE": "sqlite", "DB_NAME": str(tmp_path / "app.db")}
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT_DIR, env=env,
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "1"


async def test_sqlite_rolls_back_a_savepoint_that_opened_the_transaction(tmp_path):
    engine = prepare_sqlite(build_engine(_sqlite(tmp_path)))
    factory = async_sessionmaker(engine, expire_on_commit=False)
    count = text("SELECT count(*) FROM t")
    try:
        async with engine.begin() as conn:
            await conn.exec_driver_sql("CREATE TABLE t (id INTEGER PRIMARY KEY)")

        async with factory() as session:
            await session.execute(text("SELECT 1"))
            async with session.begin_nested():
                await session.execute(text("INSERT INTO t (id) VALUES (1)"))
            await session.rollback()
        async with factory() as session:
            assert (await session.execute(count)).scalar() == 0

        async with factory() as session:
            await session.execute(text("INSERT INTO t (id) VALUES (5)"))
            async with session.begin_nested():
                await session.execute(text("INSERT INTO t (id) VALUES (6)"))
            await session.rollback()
        async with factory() as session:
            assert (await session.execute(count)).scalar() == 0
    finally:
        await engine.dispose()
