"""The interactive API docs are off unless API_DOCS_ENABLED is set."""
import pytest
from httpx import ASGITransport, AsyncClient

import main
from djast.settings import Settings, settings

PATHS = ["/docs", "/redoc", "/openapi.json"]


def test_api_docs_are_off_by_default():
    # The class default, not `settings`: dev.env switches the docs on.
    assert Settings.model_fields["API_DOCS_ENABLED"].default is False


@pytest.mark.parametrize("enabled, expected", [(False, 404), (True, 200)])
async def test_api_docs_follow_the_setting(monkeypatch, enabled, expected):
    monkeypatch.setattr(settings, "API_DOCS_ENABLED", enabled)
    app = main.create_app()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
        for path in PATHS:
            assert (await client.get(path)).status_code == expected, path
