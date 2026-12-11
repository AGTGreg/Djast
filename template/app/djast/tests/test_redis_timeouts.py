"""Every framework Redis client gives up on a stalled Redis."""
import asyncio
import time
from unittest.mock import patch

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from taskiq.exceptions import SendTaskError

from djast.rate_limit import build_limiter
from djast.settings import settings


def _timeouts(connection_kwargs: dict) -> tuple:
    return connection_kwargs.get("socket_timeout"), connection_kwargs.get("socket_connect_timeout")


def _redis_broker(broker_url: str = "redis://localhost:6379/3", backend_url: str = "redis://localhost:6379/4"):
    with (
        patch.object(settings, "TASKIQ_BROKER_URL", broker_url),
        patch.object(settings, "TASKIQ_RESULT_BACKEND_URL", backend_url),
    ):
        from djast.taskiq import _build_broker

        return _build_broker()


def test_limiter_storage_has_socket_timeouts():
    limiter = build_limiter("redis://localhost:6379/2", memory_fallback=True)
    kwargs = limiter._storage.storage.connection_pool.connection_kwargs
    assert _timeouts(kwargs) == (0.5, 0.5)


def test_auth_redis_client_has_socket_timeouts():
    from auth.utils.auth_backend import redis_client

    assert _timeouts(redis_client.connection_pool.connection_kwargs) == (1, 1)


def test_result_backend_has_socket_timeouts():
    broker = _redis_broker()
    assert _timeouts(broker.result_backend.redis_pool.connection_kwargs) == (1, 1)


def test_url_query_overrides_code_timeout():
    client = aioredis.from_url(
        "redis://localhost:6379/1?socket_timeout=2", socket_timeout=1, socket_connect_timeout=1,
    )
    assert client.connection_pool.connection_kwargs["socket_timeout"] == 2

    limiter = build_limiter("redis://localhost:6379/2?socket_timeout=3", memory_fallback=True)
    assert limiter._storage.storage.connection_pool.connection_kwargs["socket_timeout"] == 3

    broker = _redis_broker(backend_url="redis://localhost:6379/4?socket_timeout=4")
    assert broker.result_backend.redis_pool.connection_kwargs["socket_timeout"] == 4


@pytest_asyncio.fixture
async def stalled_redis():
    """A server that accepts connections and never replies."""
    async def hold(reader, writer):
        await reader.read()  # until the client goes away
        writer.close()

    server = await asyncio.start_server(hold, "127.0.0.1", 0)
    yield f"redis://127.0.0.1:{server.sockets[0].getsockname()[1]}/0"
    server.close()
    await server.wait_closed()


async def test_kiq_raises_send_task_error_when_redis_stalls(stalled_redis):
    broker = _redis_broker(stalled_redis, stalled_redis)

    @broker.task
    async def noop() -> None:
        pass

    try:
        with patch("djast.taskiq._KICK_TIMEOUT_SECONDS", 0.2):
            started = time.monotonic()
            with pytest.raises(SendTaskError):
                await asyncio.wait_for(noop.kiq(), 3)
            assert time.monotonic() - started < 1
    finally:
        await broker.connection_pool.disconnect()
