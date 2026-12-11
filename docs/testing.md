# Testing

Djast ships a pytest suite for its own apps (`auth`, `admin`, `djast`) and the
fixtures your app's tests build on. Config lives in `app/pyproject.toml`
(`asyncio_mode = "auto"`, so `async def test_*` needs no decorator).

```bash
docker compose exec app python -m pytest
docker compose exec app python -m pytest auth/tests -q
docker compose exec app python -m pytest -k signup
```

---

## Smoke tests

`app/smoke_tests.txt` lists a few Djast tests that cover the framework's main
paths: health checks, app discovery, the task queue, email, login and token
refresh, and the admin API. Run them with your own app's tests while you work:

```bash
docker compose exec app sh -c 'python -m pytest -q $(grep -v "^#" smoke_tests.txt) myapp/tests'
```

`sh -c` makes the `grep` run inside the container, where the file sits next to
the tests.

Run the full suite, in both auth modes, before you consider the work done.

---

## Shared fixtures

Defined in `app/conftest.py`, available to every test under `app/`:

| Fixture | Scope | What it gives you |
|---------|-------|-------------------|
| `db_engine` | function | An async engine. **No schema.** |
| `db_session` | function | An `AsyncSession` bound to that engine |
| `schema` | function | Creates the whole schema, drops it afterwards |
| `auth_mode` | session | `"django"` or `"email"` — the mode this process runs under |
| `redis_lifecycle` | function, autouse | Reconnects the shared Redis client on the current event loop |
| `redis_cleanup` | function, autouse | Flushes the suite's Redis DB before and after each test |
| `auth_client` | function | The app and an `AsyncClient`; yields `(client, mode, db_session)`. Use it for anything that needs an authenticated request |

### The suite has its own Redis database

The suite uses Redis DB 15 of `REDIS_URL` for auth state and rate-limit
counters, so the flushes never delete the app's data. Set `TEST_REDIS_URL` to a
free database when your Redis allows only DB 0, is a unix socket, or has DB 15
in use. The suite refuses to start on a database the app uses.

### `db_engine` manages no schema — on purpose

Every client fixture creates and drops the schema it needs, through the `schema`
fixture. **Do not add `create_all`/`drop_all` to `db_engine`.** Two fixtures both
managing the schema will fight, and the symptom is a foreign-key error in an
unrelated test rather than anything pointing at the cause.

### Release the session before the schema is dropped

A fixture that hands a session to the app via `dependency_overrides` must roll it
back before teardown drops the tables:

```python
app.dependency_overrides.clear()
await db_session.rollback()      # <- required
```

On SQLite this looks optional. On PostgreSQL the session sits idle in a
transaction holding locks, `DROP TABLE` blocks on it, and the suite **hangs with
no traceback**.

---

## Auth mode is a build-time choice

`AUTH_USER_MODEL_TYPE` decides the shape of `User`, and that shape is fixed when
`auth.models` is imported. A process runs under one mode. The suite therefore
runs once per mode:

```bash
docker compose exec app python -m pytest
docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest
```

Use the `auth_mode` fixture in a test that only makes sense in one mode:

```python
async def test_login_with_username(auth_client, auth_mode):
    if auth_mode != "django":
        pytest.skip("username login only exists in django mode")
```

`auth/tests/helpers.py` has `new_user_payload(mode, password=...)` and `signup_and_login(...)`,
which build the right payload for either mode — prefer those over hand-written
username/email dicts.

### Do not switch modes inside a process

Redefining `User` at runtime means `clear_mappers()` and
`Base.metadata.clear()`. **Both are global.** They unmap every model in the
process, including your app's, and nothing restores them:

```
>>> clear_mappers(); Base.metadata.clear()
>>> orgs.models.Organisation.__table__
AttributeError: type object 'Organisation' has no attribute '__table__'
```

From that point the class cannot be constructed, its table is gone from
`Base.metadata` so `create_all` never creates it, and `admin/registry.py` — which
introspects every registered model at import — raises. The framework's fixtures
used to do this; they no longer do, and
`auth/tests/test_model_isolation.py` fails if it comes back.

---

## Running against PostgreSQL

The default test engine is in-memory SQLite: fast, and a fresh database per test.
It is not what you deploy on. Point the suite at the compose PostgreSQL with
`TEST_DATABASE_URL`:

```bash
# Once: create the test database.
docker compose exec db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "CREATE DATABASE test_db OWNER $POSTGRES_USER;"'

docker compose exec app sh -c 'TEST_DATABASE_URL="postgresql+asyncpg://$DB_USER:$DB_PASSWORD@db:5432/test_db" python -m pytest'
```

The single quotes leave the variables to the container, which reads them from
`dev.env`. For email mode add `-e AUTH_USER_MODEL_TYPE=email` after `exec`.

Run it before calling a database change done, and in CI. A whole class of bug — teardown deadlocks, stale table shapes,
foreign-key ordering — is invisible on per-test in-memory SQLite and certain on a
real database.

---

## What the suite cannot see

Tests run in one process that imports the application itself. Anything whose correctness depends on a **separate
process** is outside their reach:

- **Task registration.** Under test, the task module is always imported, so the
  task is always registered. In deployment the worker is a separate process. See
  [Task Queue](taskiq.md#how-the-worker-finds-your-tasks).
- **Lazy imports in task bodies.** Same reason — the test process has the app
  root on `sys.path`; the worker needs `PYTHONPATH`.
- **What the image contains.** Tests run from a source checkout, so a file
  excluded by `.dockerignore` is still present. `migrations/` is the one that
  bites. See [Production Deployment](production-deployment.md).

For these, check the running container once after adding an app:

```bash
docker compose logs taskiq-worker | grep Importing
docker compose exec app python manage.py migrate
```

---

## Testing your own app

```python
# myapp/tests/test_views.py
from auth.tests.helpers import signup_and_login


async def test_list_requires_auth(auth_client):
    client, _mode, _db = auth_client
    assert (await client.get("/api/v1/myapp/items")).status_code == 401


async def test_list_returns_items(auth_client):
    client, mode, session = auth_client
    _user_id, token = await signup_and_login(client, mode)

    from myapp.models import Item
    await Item.objects(session).create(name="one")

    resp = await client.get(
        "/api/v1/myapp/items",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert [i["name"] for i in resp.json()] == ["one"]
```

Your models are picked up by the `schema` fixture automatically — anything
importable and mapped on `Base` is created. Nothing to register.

For task tests see [Task Queue → Testing](taskiq.md#testing).
