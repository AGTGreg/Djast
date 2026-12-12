# Task Queue (Taskiq)

Djast uses [Taskiq](https://taskiq-python.github.io/) as its async-native task queue, backed by Redis.

## Configuration

All settings live in `djast/settings.py` and can be overridden via environment variables:

| Setting | Default | Description |
|---------|---------|-------------|
| `TASKIQ_BROKER_URL` | `redis://redis:6379/3` | Redis URL for the task broker |
| `TASKIQ_RESULT_BACKEND_URL` | `redis://redis:6379/4` | Redis URL for task results |
| `TASKIQ_RESULT_EX_TIME` | `3600` | Result expiry time in seconds |
| `TASKIQ_RETRY_MAX_ATTEMPTS` | `3` | Attempts in all, the first run included (0 removes retries) |
| `TASKIQ_RETRY_DELAY` | `5.0` | Wait before a retry, times the retry number (seconds) |
| `TASKIQ_RETRY_MAX_DELAY` | `120.0` | Cap on that wait (seconds) |
| `EMAIL_USE_TASKIQ` | `False` | Route emails through the task queue |

## Defining Tasks

Tasks live in `tasks.py` within each app module. The broker is imported from `djast.taskiq`:

```python
# myapp/tasks.py
from djast.taskiq import broker


@broker.task
async def process_order(order_id: int) -> str:
    # your async logic here
    return f"Processed order {order_id}"
```

### How the worker finds your tasks

Taskiq registers a task when the module defining it is **imported**. The worker
must therefore import every app's `tasks.py`, and the compose files do that with
`--fs-discover`:

```yaml
command: ["taskiq", "worker", "djast.taskiq:broker",
          "--fs-discover", "--tasks-pattern", "*/tasks.py", "djast.tasks"]
```

`*/tasks.py` matches one level down, which is exactly the `<app>/tasks.py`
convention. Put a task anywhere else and it will not be registered: enqueuing
still succeeds, the worker logs `task <module>:<name> is not found`, and the work
never happens. Check the worker log on startup — it prints one
`Importing tasks from module ...` line per module it found.

### Lazy imports inside a task body

The worker and scheduler set `PYTHONPATH=/app`. Keep it. Taskiq puts the working
directory on `sys.path` only while its own startup imports run, then takes it
off again, so a module that was not imported at startup cannot be resolved later:

```python
@broker.task
async def process_order(order_id: int) -> str:
    from catalogs.models import Product   # <- needs PYTHONPATH to resolve
    ...
```

Without `PYTHONPATH`, that raises `ModuleNotFoundError: No module named
'catalogs'`, the broker records the failure, and nothing visible happens. Lazy
imports in task bodies are the normal way to avoid import cycles, so this is not
an edge case.

### Calling Tasks from Views

Use `.kiq()` to enqueue a task from an endpoint:

```python
from myapp.tasks import process_order


@router.post("/orders/{order_id}/process")
async def trigger_processing(order_id: int):
    task = await process_order.kiq(order_id)
    return {"task_id": task.task_id}
```

When the task reads rows the view wrote, commit just before `.kiq()`, as the
view's last step. The session commits only when the view returns, so a worker
that picks the task up sooner would not find the row:

```python
from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession
from djast.database import get_async_session
from myapp.models import Order
from myapp.schemas import OrderCreate
from myapp.tasks import fulfil_order


@router.post("/orders", status_code=201)
async def create_order(
    data: OrderCreate,
    session: AsyncSession = Depends(get_async_session),
):
    order = await Order.objects(session).create(**data.model_dump())
    await session.commit()
    await fulfil_order.kiq(order.id)
    return {"id": order.id}
```

Pass ids, not ORM objects: the task loads the row in its own session. The
dependency's own commit afterwards has nothing left to do. If the enqueue then
fails (Redis down), the row stays without its task, so work that must never be
lost needs a retry or a periodic sweep that finds rows still waiting.

If Redis does not take the task within 2 seconds, `.kiq()` raises
`taskiq.exceptions.SendTaskError` instead of waiting. The task may still have
been queued if Redis answered late, so a retry can run it twice. Catch
`SendTaskError` where a failed enqueue must not fail the request.

Reading a result gives up after 1 second of Redis silence; add
`?socket_timeout=<seconds>` to `TASKIQ_RESULT_BACKEND_URL` to change that.
Never add `socket_timeout` to `TASKIQ_BROKER_URL`: the worker waits on that
connection for new tasks, and the timeout would cut the wait.

### Getting Task Results

```python
task = await process_order.kiq(order_id)
result = await task.wait_result(timeout=10)

if result.is_err:
    print(f"Task failed: {result.return_value}")
else:
    print(f"Result: {result.return_value}")
    print(f"Execution time: {result.execution_time}s")
```

## Cron / Scheduled Tasks

Djast includes a built-in scheduler. Add cron schedules directly on task decorators:

```python
@broker.task(schedule=[{"cron": "0 3 * * *"}])
async def daily_cleanup():
    """Runs every day at 3 AM UTC."""
    ...


@broker.task(schedule=[{"cron": "*/5 * * * *", "args": [100]}])
async def check_thresholds(limit: int):
    """Runs every 5 minutes with limit=100."""
    ...
```

The scheduler is run as a separate process (see [Running Workers](#running-workers) below).

## CPU-Bound Tasks

For CPU-intensive work, define the task as a regular `def` (not `async def`) and run the worker with the `--use-process-pool` flag. TaskIQ will execute sync tasks in a separate process, keeping the event loop free:

```python
from djast.taskiq import broker


@broker.task
def heavy_computation(data: str) -> str:
    # CPU-intensive sync code — runs in a process pool
    return data.upper() * 1000
```

```bash
taskiq worker djast.taskiq:broker myapp.tasks --use-process-pool --reload
```

## Retry Behaviour

Only a task declared with `retry_on_error=True` is retried:

```python
@broker.task(retry_on_error=True, max_retries=5)  # max_retries overrides TASKIQ_RETRY_MAX_ATTEMPTS
async def fragile_task():
    ...
```

- `TASKIQ_RETRY_MAX_ATTEMPTS` (or `max_retries`) counts every attempt: `3` is
  the first run plus 2 retries, `1` never retries, and `0` removes the retry
  middleware altogether.
- Before retry *n* the worker waits `TASKIQ_RETRY_DELAY` × *n* seconds, capped
  at `TASKIQ_RETRY_MAX_DELAY`, plus up to 1 second of jitter. With the
  defaults: about 5 s, then about 10 s.
- The worker waits in the task's place, so a waiting retry holds one of the
  `--max-async-tasks` slots. A stopped worker finishes the wait and sends the
  retry if both fit in its stop grace period; otherwise the retry is lost.

### Delivery guarantee

Delivery is at-most-once: the Redis list broker hands each task to one worker
and keeps no copy. A task is lost if its worker:

- is stopped and does not finish it within the stop grace period. In
  `docker-compose.prod.yml` and `docker-compose.dokploy.yml` the
  `taskiq-worker` service has `stop_grace_period: 60s`: on `SIGTERM` the worker
  stops taking tasks and finishes the running ones. Raise it for longer tasks.
- is killed for using too much memory;
- crashes.

A retry waiting in the worker counts as a running task, so the grace period
covers the wait: keep it above your longest task plus its retry wait.

A `retry_on_error` task may run twice (it can fail after its work is done, and
a `.kiq()` that timed out may still have queued it), so make such tasks
idempotent. Work that must never be lost gets a database row as well, and a
periodic sweep that finds rows still waiting and enqueues them again.

**Opt-in: `RedisStreamBroker`.** taskiq-redis's stream broker keeps each task
until a worker acknowledges it, so a task whose worker died is delivered again.
Djast does not use it by default. To switch in `djast/taskiq.py`, give it:

- `maxlen`, so the stream does not grow without bound;
- `unacknowledged_lock_timeout`, so a lock held by a killed worker is released;
- an `idle_timeout` (milliseconds) above your longest task plus its retry wait.
  A waiting retry keeps its message unacknowledged, and a shorter timeout hands
  it to a second worker, which runs the task twice;
- a new `queue_name`. The old `taskiq` key is a list while tasks wait in it, so
  `XADD` to it fails with `WRONGTYPE`.

## Email Integration

When `EMAIL_USE_TASKIQ=True`, emails sent via `send_email()` and `send_template_email()` are dispatched through the task queue instead of being sent inline. This means endpoints return immediately without waiting for SMTP.

**Important limitations:**

- **Console backend is never affected.** When `EMAIL_BACKEND` is the console backend, emails are always sent directly regardless of the `EMAIL_USE_TASKIQ` setting. This keeps development simple.

- **Attachments are not supported with Taskiq.** Binary attachment data cannot be efficiently serialised through Redis. If you call `send_email()` with attachments while `EMAIL_USE_TASKIQ=True` (and a non-console backend), a `ValueError` is raised:

  ```
  ValueError: Email attachments are not supported when EMAIL_USE_TASKIQ
  is enabled. Either send without attachments or set EMAIL_USE_TASKIQ=False.
  ```

  To send emails with attachments, set `EMAIL_USE_TASKIQ=False` or remove the attachments.

## Running Workers

### Docker Compose (recommended)

The `docker-compose.yaml` includes `taskiq-worker` and `taskiq-scheduler` services. They start automatically with `docker compose up`.

### Manual

```bash
cd app

# Start a worker (processes tasks)
PYTHONPATH=. taskiq worker djast.taskiq:broker \
    --fs-discover --tasks-pattern "*/tasks.py" djast.tasks --reload

# Start the scheduler (dispatches cron tasks)
PYTHONPATH=. taskiq scheduler djast.scheduler:scheduler \
    --fs-discover --tasks-pattern "*/tasks.py" djast.tasks --reload
```

`--fs-discover` means you never maintain a list of task modules by hand. Naming
modules explicitly instead works, but a module you forget to add is a task that
silently never runs.

### Worker CLI Flags

| Flag | Description |
|------|-------------|
| `--workers N` | Number of child worker processes (default: 2) |
| `--max-async-tasks N` | Max simultaneous async tasks per worker |
| `--reload` | Auto-reload on code changes (dev only) |

## Testing

> **The test suite cannot see a broken worker.** Tests run inside a
> process that imports the application itself, so a task is always
> registered and always importable under test. Task registration and lazy
> imports only break where the worker is a *separate process* — that is,
> everywhere real. After adding an app with tasks, check the worker log once:
> `docker compose logs taskiq-worker | grep Importing`.

Tests keep the broker `TASKIQ_BROKER_URL` names, so an un-mocked `.kiq()`
reaches the running dev worker. Call the task function directly, or mock
`.kiq()`:

```python
import pytest


@pytest.mark.asyncio
async def test_my_task():
    from myapp.tasks import my_task

    # Call the task function directly (not via .kiq())
    result = await my_task(arg="value")
    assert result == expected
```

To test that a view enqueues a task, mock the task's `.kiq()` method:

```python
from unittest.mock import AsyncMock, patch


@pytest.mark.asyncio
async def test_view_enqueues_task():
    mock_kiq = AsyncMock()
    with patch("myapp.tasks.my_task.kiq", mock_kiq):
        response = await client.post("/endpoint")
        assert response.status_code == 200
        mock_kiq.assert_called_once_with(expected_arg)
```
