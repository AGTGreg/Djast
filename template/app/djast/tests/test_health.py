from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import async_sessionmaker

import main
from djast.database import get_async_session
from djast.settings import settings


@pytest_asyncio.fixture(scope="function")
async def health_client(db_engine, schema):
    """Set up the app with a test database for health checks."""
    test_session_factory = async_sessionmaker(
        db_engine, expire_on_commit=False
    )

    app = main.app

    async def _override_session():
        async with test_session_factory() as session:
            yield session

    app.dependency_overrides[get_async_session] = _override_session

    with patch("djast.database.async_session_factory", test_session_factory):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://test",
        ) as client:
            yield client

    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_health_liveness_returns_200(health_client):
    resp = await health_client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


@pytest.mark.asyncio
async def test_health_ready_all_services_up(health_client):
    with patch("djast.health.aioredis") as mock_redis_mod:
        mock_client = AsyncMock()
        mock_client.ping = AsyncMock(return_value=True)
        mock_client.aclose = AsyncMock()
        mock_redis_mod.from_url.return_value = mock_client

        resp = await health_client.get("/health/ready")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["database"] == "ok"
        assert data["redis"] == "ok"


@pytest.mark.asyncio
async def test_health_ready_database_down(health_client):
    with patch("djast.health.aioredis") as mock_redis_mod:
        mock_client = AsyncMock()
        mock_client.ping = AsyncMock(return_value=True)
        mock_client.aclose = AsyncMock()
        mock_redis_mod.from_url.return_value = mock_client

        with patch(
            "djast.database.async_session_factory",
            side_effect=Exception("DB down"),
        ):
            resp = await health_client.get("/health/ready")
            assert resp.status_code == 503
            data = resp.json()
            assert data["database"] == "unavailable"
            assert data["redis"] == "ok"
            assert data["status"] == "unavailable"


@pytest.mark.asyncio
async def test_health_ready_redis_down(health_client):
    with patch("djast.health.aioredis") as mock_redis_mod:
        mock_redis_mod.from_url.side_effect = Exception("Redis down")

        resp = await health_client.get("/health/ready")
        assert resp.status_code == 503
        data = resp.json()
        assert data["database"] == "ok"
        assert data["redis"] == "unavailable"
        assert data["status"] == "unavailable"


@pytest.mark.asyncio
async def test_health_ready_redis_check_times_out(health_client):
    with patch("djast.health.aioredis") as mock_redis_mod:
        client = mock_redis_mod.from_url.return_value
        client.ping = AsyncMock()
        client.aclose = AsyncMock()

        await health_client.get("/health/ready")

        kwargs = mock_redis_mod.from_url.call_args.kwargs
        assert kwargs["socket_timeout"] == 1
        assert kwargs["socket_connect_timeout"] == 1


@pytest.mark.asyncio
async def test_health_endpoints_not_under_api_prefix(health_client):
    resp = await health_client.get(f"{settings.APP_PREFIX}/health")
    assert resp.status_code in (404, 405)
