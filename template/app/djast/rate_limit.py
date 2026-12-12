from slowapi import Limiter
from slowapi.util import get_remote_address
from djast.settings import settings


def build_limiter(storage_uri: str, memory_fallback: bool) -> Limiter:
    """A limiter with no global default limits (explicit only).

    memory_fallback: when the storage (Redis) is unreachable, count in this
    process's memory and keep limiting, instead of answering 500. slowapi
    logs a warning on the switch and moves back once the storage answers.
    (slowapi's swallow_errors does not help here: in 0.1.10 a decorated
    endpoint still fails afterwards on the missing view_rate_limit.)
    """
    limiter = Limiter(
        key_func=get_remote_address,
        storage_uri=storage_uri,
        default_limits=[],
        in_memory_fallback_enabled=memory_fallback,
        # ponytail: slowapi's Redis client is synchronous, so a stalled Redis
        # blocks the event loop for up to this long per call before the
        # fallback takes over. Query parameters on the URL override it.
        storage_options={"socket_timeout": 0.5, "socket_connect_timeout": 0.5},
    )
    # slowapi adds a handler that drops every record to its logger, which
    # also stops Python's last-resort stderr output. Remove it so its
    # warnings show like any other library's: the fallback warning, and one
    # "ratelimit ... exceeded" line with the client IP per rejected request.
    limiter.logger.handlers = [
        h for h in limiter.logger.handlers if type(h).__name__ != "BlackHoleHandler"
    ]
    return limiter


limiter = build_limiter(settings.RATE_LIMIT_REDIS_URL, settings.RATE_LIMIT_MEMORY_FALLBACK)
