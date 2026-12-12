from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from djast.settings import ROOT_DIR


class DatabaseConfig:
    def get_url(self, config: dict[str, Any]) -> str | URL:
        raise NotImplementedError

    def get_engine_options(self, config: dict[str, Any]) -> dict[str, Any]:
        return {}


class SqliteConfig(DatabaseConfig):
    def get_url(self, config: dict[str, Any]) -> str | URL:
        path = config.get("NAME")
        if not path:
            raise ValueError("SQLite database name (path) is required")

        if isinstance(path, str):
            path = Path(path)

        if not path.is_absolute():
            path = ROOT_DIR / path

        # Ensure directory exists
        path.parent.mkdir(parents=True, exist_ok=True)

        return f"sqlite+aiosqlite:///{path}"

    def get_engine_options(self, config: dict[str, Any]) -> dict[str, Any]:
        return {}


class PostgresConfig(DatabaseConfig):
    def get_url(self, config: dict[str, Any]) -> str | URL:
        return URL.create(
            drivername="postgresql+asyncpg",
            username=config.get("USER"),
            password=config.get("PASSWORD"),
            host=config.get("HOST"),
            port=config.get("PORT"),
            database=config.get("NAME"),
        )

    def get_engine_options(self, config: dict[str, Any]) -> dict[str, Any]:
        return {
            "pool_pre_ping": True,
            "pool_size": config.get("POOL_SIZE", 20),
            "max_overflow": config.get("MAX_OVERFLOW", 10)
        }


ENGINES = {
    "sqlite": SqliteConfig(),
    "postgres": PostgresConfig(),
    "postgresql": PostgresConfig(),
}


def build_engine(
    db_config: dict[str, Any], echo: bool = False, hide_parameters: bool = True
) -> AsyncEngine:
    """Build the async engine. `hide_parameters` leaves SQLAlchemy's listing of
    bound values out of echo output and failed-statement messages; the
    driver's own error text can still quote a value."""
    engine_type = db_config.get("ENGINE")
    if engine_type not in ENGINES:
        raise ValueError(f"Unsupported engine: {engine_type}")

    config_handler = ENGINES[engine_type]
    url = config_handler.get_url(db_config)
    options = config_handler.get_engine_options(db_config)
    options["echo"] = echo
    options["hide_parameters"] = hide_parameters

    if "OPTIONS" in db_config:
        options.update(db_config["OPTIONS"])

    return create_async_engine(url, **options)


def prepare_sqlite(engine: AsyncEngine) -> AsyncEngine:
    """Make a SQLite engine behave like PostgreSQL on two points; any other
    engine is returned unchanged.

    - Foreign keys are enforced, ``ON DELETE CASCADE`` included. SQLite
      leaves them off on every new connection.
    - A savepoint never opens the transaction. SQLite's driver starts one only
      before a write, so a savepoint taken first would become the outermost
      transaction, and releasing it would commit.

    The app and test engines use it. Migrations run without it: Alembic
    rebuilds a SQLite table by copy, drop and rename, and with foreign keys on
    the drop would cascade-delete the child rows.
    """
    if engine.dialect.name != "sqlite":
        return engine

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_foreign_keys(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    @event.listens_for(engine.sync_engine, "savepoint")
    def _begin_before_savepoint(conn, _name):
        if not conn.connection.driver_connection.in_transaction:
            conn.exec_driver_sql("BEGIN")

    return engine
