"""The test suite runs on its own Redis database, never on the app's."""
import pytest
from redis.connection import parse_url

from djast.settings import Settings, settings


def test_suite_redis_is_not_the_apps():
    from auth.utils.auth_backend import redis_client
    from djast.rate_limit import limiter

    app = Settings()
    assert settings.REDIS_URL == settings.RATE_LIMIT_REDIS_URL
    assert settings.REDIS_URL not in {app.REDIS_URL, app.RATE_LIMIT_REDIS_URL}

    db = parse_url(settings.REDIS_URL).get("db", 0)
    assert redis_client.connection_pool.connection_kwargs["db"] == db
    assert limiter._storage.storage.connection_pool.connection_kwargs["db"] == db


def test_test_redis_url_swaps_only_the_db(monkeypatch):
    from conftest import _test_redis_url

    monkeypatch.delenv("TEST_REDIS_URL", raising=False)
    assert (
        _test_redis_url("rediss://:pw@cache.example.com:6380/1?ssl_cert_reqs=none", [])
        == "rediss://:pw@cache.example.com:6380/15?ssl_cert_reqs=none"
    )
    assert _test_redis_url("redis://redis:6379", []) == "redis://redis:6379/15"
    assert _test_redis_url("redis://redis:6379?db=1", []) == "redis://redis:6379/15"
    with pytest.raises(RuntimeError, match="TEST_REDIS_URL"):
        _test_redis_url("unix:///run/redis.sock?db=1", [])

    monkeypatch.setenv("TEST_REDIS_URL", "redis://other:6379/0")
    assert _test_redis_url("redis://redis:6379/1", []) == "redis://other:6379/0"


def test_test_redis_url_refuses_an_app_db(monkeypatch):
    from conftest import _test_redis_url

    monkeypatch.delenv("TEST_REDIS_URL", raising=False)
    with pytest.raises(RuntimeError, match="TEST_REDIS_URL"):
        _test_redis_url("redis://redis:6379/1", ["redis://redis:6379/15", "memory://"])
    assert (
        _test_redis_url("redis://redis:6379/1", ["redis://redis:6379/1", "redis://redis:6379/2"])
        == "redis://redis:6379/15"
    )

    monkeypatch.setenv("TEST_REDIS_URL", "redis://redis:6379/2")
    with pytest.raises(RuntimeError, match="TEST_REDIS_URL"):
        _test_redis_url("redis://redis:6379/1", ["redis://redis:6379/1", "redis://redis:6379/2"])
