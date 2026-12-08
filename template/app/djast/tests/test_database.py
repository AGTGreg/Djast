"""Engine defaults: no SQL echo, and SQLAlchemy's listing of bound values kept out of error messages."""
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from djast import database
from djast.db.engine import build_engine
from djast.settings import Settings, settings


def _sqlite(tmp_path) -> dict:
    return {"ENGINE": "sqlite", "NAME": str(tmp_path / "engine.db")}


def test_db_echo_defaults_off():
    assert Settings.model_fields["DB_ECHO"].default is False


def test_build_engine_hides_parameters_by_default(tmp_path):
    engine = build_engine(_sqlite(tmp_path))
    assert engine.sync_engine.hide_parameters is True
    assert engine.sync_engine.echo is False


async def test_a_failed_statement_does_not_show_its_values(tmp_path):
    engine = build_engine(_sqlite(tmp_path))
    async with engine.connect() as conn:
        with pytest.raises(DBAPIError) as failure:
            await conn.execute(
                text("SELECT * FROM no_such_table WHERE secret = :secret"),
                {"secret": "pbkdf2_sha256$not-for-logs"},
            )
    await engine.dispose()
    assert "not-for-logs" not in str(failure.value)


def test_the_app_engine_follows_the_settings():
    """Echo only when DB_ECHO is on; bound values shown only while DEBUG is on."""
    assert database.engine.sync_engine.echo is settings.DB_ECHO
    assert database.engine.sync_engine.hide_parameters is (not settings.DEBUG)
