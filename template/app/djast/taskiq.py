from __future__ import annotations

import asyncio
import logging
from typing import Any

from taskiq import BrokerMessage, InMemoryBroker, TaskiqMessage
from taskiq.kicker import AsyncKicker
from taskiq.middlewares.smart_retry_middleware import SmartRetryMiddleware
from taskiq_redis import ListQueueBroker, RedisAsyncResultBackend

from djast.settings import settings

logger = logging.getLogger(__name__)


class _DelayedRetryMiddleware(SmartRetryMiddleware):
    """SmartRetryMiddleware whose retries wait before they run again.

    The parent sends the retry at once with a ``delay`` label, which the Redis
    list broker ignores. Here the worker waits the delay itself, holding one
    ``--max-async-tasks`` slot. A stopped worker finishes the wait and sends
    the retry if both fit in its stop grace period; otherwise the retry is
    lost.
    """

    async def on_send(
        self,
        kicker: AsyncKicker[Any, Any],
        message: TaskiqMessage,
        delay: float,
    ) -> None:
        await asyncio.sleep(delay)
        await kicker.kiq(*message.args, **message.kwargs)


# ponytail: a fixed bound on queueing a task; make it a setting only if a
# deployment shows it needs one. The broker's own pool gets no socket timeout,
# because the worker's BRPOP waits on it.
_KICK_TIMEOUT_SECONDS = 2.0


class _BoundedListQueueBroker(ListQueueBroker):
    """ListQueueBroker whose enqueue gives up after ``_KICK_TIMEOUT_SECONDS``.

    ``.kiq()`` then raises ``SendTaskError``; the task may still have been
    queued if Redis answered late.
    """

    async def kick(self, message: BrokerMessage) -> None:
        async with asyncio.timeout(_KICK_TIMEOUT_SECONDS):
            await super().kick(message)


def _build_broker() -> InMemoryBroker | ListQueueBroker:
    """Build the Taskiq broker from settings.

    Returns an ``InMemoryBroker`` when the URL is empty or set to
    ``"memory://"`` (useful for testing).  Otherwise returns a Redis-backed
    ``ListQueueBroker`` with result backend and retry middleware.
    """
    url = settings.TASKIQ_BROKER_URL
    if not url or url == "memory://":
        return InMemoryBroker()

    result_backend = RedisAsyncResultBackend(
        redis_url=settings.TASKIQ_RESULT_BACKEND_URL,
        result_ex_time=settings.TASKIQ_RESULT_EX_TIME,
        socket_timeout=1,
        socket_connect_timeout=1,
    )

    _broker = _BoundedListQueueBroker(url=url).with_result_backend(result_backend)

    if settings.TASKIQ_RETRY_MAX_ATTEMPTS > 0:
        _broker = _broker.with_middlewares(
            _DelayedRetryMiddleware(
                default_retry_count=settings.TASKIQ_RETRY_MAX_ATTEMPTS,
                default_delay=settings.TASKIQ_RETRY_DELAY,
                use_jitter=True,
                use_delay_exponent=True,
                max_delay_exponent=settings.TASKIQ_RETRY_MAX_DELAY,
            ),
        )

    return _broker


broker = _build_broker()


def _reset_broker() -> None:
    """Replace the broker with an ``InMemoryBroker`` (used by tests)."""
    global broker
    broker = InMemoryBroker()
