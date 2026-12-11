"""Project-wide pytest fixtures.

Fixtures defined here are auto-discovered by pytest for any test under ``app/``,
so an app's own tests can use ``auth_client`` and ``schema`` without repeating
any setup. See Djast's testing docs (linked from README.md).

``AUTH_USER_MODEL_TYPE`` is a build-time choice, not a per-test one: the ``User``
model's shape is fixed when ``auth.models`` is imported. The suite therefore runs
under whichever mode the environment sets, so run it once per mode::

    AUTH_USER_MODEL_TYPE=django pytest
    AUTH_USER_MODEL_TYPE=email  pytest

Do not try to switch modes inside a running process. The previous approach --
``clear_mappers()`` + ``Base.metadata.clear()`` + ``importlib.reload()`` -- is
global: it unmaps *every* model in the process, including the application's, and
nothing restores them. See auth/tests/test_model_isolation.py.
"""
import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import pytest
import pytest_asyncio
import redis.asyncio as redis
from httpx import ASGITransport, AsyncClient
from redis.connection import parse_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from djast.settings import settings

_REDIS_SCHEMES = ("redis", "rediss")


def _redis_location(url: str) -> tuple:
    """(host, port, db) a Redis URL points at."""
    kwargs = parse_url(url)
    return kwargs.get("host"), kwargs.get("port", 6379), kwargs.get("db", 0)


def _test_redis_url(url: str, app_urls: list[str]) -> str:
    """The Redis URL the suite uses: ``TEST_REDIS_URL``, else DB 15 of ``url``.

    The suite flushes its database before and after every test, so it must
    never share one with the app. Raises if the result is one of ``app_urls``.
    """
    test_url = os.getenv("TEST_REDIS_URL")
    if not test_url:
        parts = urlsplit(url)
        if parts.scheme not in _REDIS_SCHEMES:
            raise RuntimeError(
                f"Cannot pick a test database from a {parts.scheme}:// Redis "
                "URL; set TEST_REDIS_URL."
            )
        query = urlencode(
            [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "db"]
        )
        test_url = urlunsplit((parts.scheme, parts.netloc, "/15", query, parts.fragment))
    location = _redis_location(test_url)
    for app_url in app_urls:
        if urlsplit(app_url).scheme in _REDIS_SCHEMES and _redis_location(app_url) == location:
            raise RuntimeError(
                f"The test Redis database {test_url} is one the app uses "
                f"({app_url}); set TEST_REDIS_URL to a free one."
            )
    return test_url


# Before importing the app: the auth and rate-limit Redis clients bind to these
# URLs at import. The task broker is left alone.
settings.REDIS_URL = settings.RATE_LIMIT_REDIS_URL = _test_redis_url(
    settings.REDIS_URL,
    [settings.REDIS_URL, settings.RATE_LIMIT_REDIS_URL,
     settings.TASKIQ_BROKER_URL, settings.TASKIQ_RESULT_BACKEND_URL],
)

import main  # noqa: E402
from djast.database import get_async_session  # noqa: E402
from djast.db.engine import prepare_sqlite  # noqa: E402
from djast.db.models import Base  # noqa: E402

# Default: in-memory SQLite, one fresh database per test.
# Point TEST_DATABASE_URL at the compose Postgres to run the suite against the
# backend the template actually deploys:
#   TEST_DATABASE_URL=postgresql+asyncpg://myuser:pw@db:5432/test_db pytest
TEST_DATABASE_URL = os.getenv(
    "TEST_DATABASE_URL", "sqlite+aiosqlite:///:memory:",
)


@pytest.fixture(scope="session")
def auth_mode() -> str:
    """The auth mode this process is running under ("django" or "email")."""
    return settings.AUTH_USER_MODEL_TYPE


# ---------------------------------------------------------------------------
# Redis
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture(scope="function", autouse=True)
async def redis_cleanup():
    """Flush the suite's Redis DB before and after each test.

    Auth state (token blacklist, OAuth state, email cooldowns, login lockouts)
    and SlowAPI's rate-limit counters share the one test database set above,
    so a single flush keeps state from leaking between tests.
    """
    client = redis.from_url(settings.REDIS_URL, encoding="utf-8", decode_responses=True)
    await client.flushdb()
    try:
        yield
    finally:
        await client.flushdb()
        close = getattr(client, "aclose", None)
        if callable(close):
            await close()
        else:
            await client.close()


@pytest_asyncio.fixture(scope="function", autouse=True)
async def redis_lifecycle():
    """Reconnect the module-level Redis client on the current event loop.

    ``auth.utils.auth_backend.redis_client`` is created once at import.
    ``redis.asyncio`` opens its sockets lazily and binds them to whichever loop
    is running at the time, but pytest-asyncio gives each test its own loop, so
    a pooled connection from a previous test raises when reused. That raise is
    swallowed by ``is_blacklisted``'s ``except``, which then fails closed and
    rejects a perfectly valid token.

    Disconnecting the pool around each test makes the next command reconnect on
    the loop that is actually running.
    """
    from auth.utils import auth_backend
    await auth_backend.redis_client.connection_pool.disconnect()
    try:
        yield
    finally:
        await auth_backend.redis_client.connection_pool.disconnect()


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture(scope="function")
async def db_engine():
    """Async engine for tests, disposed after each test.

    This fixture deliberately does **no** schema management: the ``schema``
    fixture owns that. Do not add ``create_all``/``drop_all`` here -- two
    fixtures both managing the schema will fight, and the failure shows up as a
    foreign-key error in an unrelated test.
    """
    engine = prepare_sqlite(
        create_async_engine(TEST_DATABASE_URL, echo=False, future=True)
    )
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture(scope="function")
async def db_session(db_engine):
    """Async session bound to the test engine."""
    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    async with factory() as session:
        yield session


@pytest_asyncio.fixture(scope="function")
async def schema(db_engine):
    """Create the schema for a test and drop it afterwards.

    Builds the whole of ``Base.metadata``, so an app's own models are created
    too -- anything importable and mapped is included, nothing to register.

    Drops first: ``create_all`` defaults to ``checkfirst=True``, so a table left
    behind by an earlier test would be kept with its old shape rather than
    rebuilt.
    """
    async with db_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with db_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def auth_client(db_session, schema, auth_mode):
    """App + HTTP client for the auth mode this process runs under.

    Yields ``(client, mode, db_session)``. Tests that only need two of the
    three can unpack with a leading underscore: ``client, _mode, _db = ...``.

    Use ``auth.tests.helpers.signup_and_login(client, mode)`` to get a token --
    it builds the right payload for either auth mode.
    """
    # Functional tests run with rate limiting off; the rate_limit_client
    # fixture re-enables it for its own tests.
    from djast.rate_limit import limiter
    limiter.enabled = False

    app = main.app
    app.dependency_overrides[get_async_session] = lambda: db_session

    # Use https so Secure cookies (refresh_token) are sent on subsequent
    # requests within the client session.
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="https://test",
    ) as c:
        yield c, auth_mode, db_session

    app.dependency_overrides.clear()
    # Release the session before the schema fixture drops the tables. Without
    # this the session sits idle-in-transaction holding locks and DROP TABLE
    # blocks on it forever -- the suite hangs with no traceback.
    await db_session.rollback()
