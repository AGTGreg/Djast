"""Engine defaults: no SQL echo, and SQLAlchemy's listing of bound values kept out of error messages."""
import os
import subprocess
import sys
from pathlib import Path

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


def test_pool_settings_come_from_the_environment():
    """DB_POOL_SIZE and DB_MAX_OVERFLOW size each process's pool; empty values keep the defaults."""
    script = (
        "from djast.settings import settings\n"
        "d = settings.DATABASES['default']\n"
        "print(d['POOL_SIZE'], d['MAX_OVERFLOW'])\n"
    )
    app_dir = Path(__file__).resolve().parents[2]

    def run(pool_size, max_overflow):
        env = {**os.environ, "DB_POOL_SIZE": pool_size, "DB_MAX_OVERFLOW": max_overflow}
        return subprocess.run(
            [sys.executable, "-c", script], cwd=app_dir, env=env,
            capture_output=True, text=True, timeout=60,
        )

    given = run("7", "3")
    assert given.returncode == 0, given.stderr
    assert given.stdout.split() == ["7", "3"]
    empty = run("", "")
    assert empty.returncode == 0, empty.stderr
    assert empty.stdout.split() == ["20", "10"]
