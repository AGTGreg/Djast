"""Rate-limited endpoints when the limiter's Redis is unreachable."""
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from slowapi.middleware import SlowAPIMiddleware

from djast.rate_limit import build_limiter
from djast.settings import Settings

DEAD_REDIS = "redis://127.0.0.1:1/0"  # nothing listens on port 1


async def _status_codes(memory_fallback: bool) -> list[int]:
    """Four calls to a 3/minute endpoint, set up like main.py, with Redis down."""
    limiter = build_limiter(DEAD_REDIS, memory_fallback=memory_fallback)
    app = FastAPI()
    app.state.limiter = limiter
    app.add_middleware(SlowAPIMiddleware)

    @app.get("/limited")
    @limiter.limit("3/minute")
    async def limited(request: Request):
        return {"ok": True}

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        return [(await client.get("/limited")).status_code for _ in range(4)]


def test_memory_fallback_is_the_default():
    assert Settings.model_fields["RATE_LIMIT_MEMORY_FALLBACK"].default is True


@pytest.mark.parametrize(
    "memory_fallback, expected",
    [(True, [200, 200, 200, 429]), (False, [500, 500, 500, 500])],
)
async def test_a_limited_endpoint_with_redis_down(memory_fallback, expected):
    """With the fallback the endpoint still serves and still limits."""
    assert await _status_codes(memory_fallback) == expected


def test_the_fallback_warning_reaches_stderr_without_logging_setup():
    """A fresh process with no logging configured, as under `fastapi dev`."""
    script = (
        "import asyncio\n"
        "from djast.tests.test_rate_limit_fallback import _status_codes\n"
        "asyncio.run(_status_codes(True))\n"
    )
    app_dir = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=app_dir, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert "falling back to in-memory storage" in result.stderr
