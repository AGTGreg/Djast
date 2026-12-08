from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from djast.settings import settings
from djast.urls import api_router
from djast.utils.discovery import discover_setup_hooks


@asynccontextmanager
async def lifespan(app: FastAPI):
    from djast.taskiq import broker

    if not broker.is_worker_process:
        await broker.startup()
    yield
    if not broker.is_worker_process:
        await broker.shutdown()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        debug=settings.DEBUG,
        lifespan=lifespan,
        docs_url="/docs" if settings.API_DOCS_ENABLED else None,
        redoc_url="/redoc" if settings.API_DOCS_ENABLED else None,
        openapi_url="/openapi.json" if settings.API_DOCS_ENABLED else None,
    )

    from djast.rate_limit import limiter
    from slowapi.middleware import SlowAPIMiddleware
    app.state.limiter = limiter
    app.add_middleware(SlowAPIMiddleware)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ALLOW_ORIGINS,
        allow_methods=settings.CORS_ALLOW_METHODS,
        allow_headers=settings.CORS_ALLOW_HEADERS,
        allow_credentials=settings.CORS_ALLOW_CREDENTIALS,
    )

    app.include_router(api_router, prefix=settings.APP_PREFIX)

    from djast.health import router as health_router
    app.include_router(health_router)

    # Auto-discover and run setup_app() hooks from app modules.
    for hook in discover_setup_hooks():
        hook(app)

    if not settings.DEBUG:
        from granian.utils.proxies import wrap_asgi_with_proxy_headers
        app = wrap_asgi_with_proxy_headers(
            app, trusted_hosts=settings.PROXY_TRUSTED_HOSTS
        )

    return app


app = create_app()
