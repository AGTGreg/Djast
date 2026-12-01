# Djast: defects found while building on it

**Date:** 2026-09-23 · **Status:** done — triaged in [djast-fix-plan.md](djast-fix-plan.md), fixed in PR #6 (merged 2026-10-08).

> **For whoever improves Djast** (`github.com/AGTGreg/Djast`). You do not need to know
> anything about the project that found these. Each entry is independent, states how to
> reproduce it, and says what the fix was.
>
> Found: September 2026, generating a project from the template and moving its test suite
> from the shipped in-memory SQLite to PostgreSQL.
>
> **Five of the six are invisible on SQLite.** They are not exotic — any project that points
> Djast's own test suite at a real database will hit them on the first full run.

---

## 1. Test fixtures deadlock on PostgreSQL by dropping the schema while holding a session

**Severity: blocks the suite entirely.** Affects `auth/tests/conftest.py` (`auth_client`),
`auth/tests/test_oauth.py` (`oauth_client`, `oauth_disabled_client`),
`auth/tests/test_rate_limit.py` (`rate_limit_client`).

Those fixtures build one `AsyncSession`, hand it to the app through
`dependency_overrides[get_async_session]`, drive several HTTP requests through it, and then
call `Base.metadata.drop_all()` **on a second connection from the same engine** — without
ever closing or rolling back the first.

On in-memory SQLite this is harmless: that configuration pools a single connection, so there
is no second connection to block. On PostgreSQL the first session is left idle in a
transaction holding row and table locks, and the `DROP TABLE` blocks on them forever. The
suite hangs rather than fails, so there is no traceback to read.

Observed with `pg_stat_activity`:

```
565 | idle in transaction | SELECT auth_email_address... WHERE email = $1
566 | active              | DROP TABLE auth_email_address   <-- blocked
```

**Fix** — release the session before the teardown drops the schema:

```python
    app.dependency_overrides.clear()
    await db_session.rollback()          # <-- add this
    async with db_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
```

**Suggested hardening:** bound the wait so a future instance of this class of bug fails
loudly instead of hanging. `SET LOCAL lock_timeout = '5s'` inside the teardown transaction
turns an indefinite hang into an error naming the blocked statement.

---

## 2. Mode-switching fixtures leave `auth_user` in the wrong shape

**Severity: 88 failing tests in our run.** Affects the same fixtures plus
`admin/tests/test_views.py` (`admin_client`).

Each fixture calls `clear_mappers()`, `Base.metadata.clear()` and `importlib.reload(...)` to
redefine `User` for the auth mode it is parametrised over, then calls `create_all()`.
`create_all` defaults to `checkfirst=True`, so if a table named `auth_user` already exists —
in the **other** mode's shape, left by a previous test — the CREATE is skipped and the
physical table keeps the wrong columns. Every subsequent insert then fails on a column the
model does not know about, surfacing as an opaque `500` from `signup`'s broad
`except Exception`.

Reproduces by running `auth/tests/test_views.py::test_signup_success` alone: it fails for
**both** parametrised modes, because the shape tracks whatever ran beforehand.

**Fix** — drop before creating, so the reloaded metadata rebuilds its own tables:

```python
    async with db_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)   # <-- add this
        await conn.run_sync(Base.metadata.create_all)
```

---

### Update, 2026-09-16 — this one resurfaced, and it will again

The repair above stopped the deadlock, but the same fixture carries a second
fault with the same root cause: it calls `Base.metadata.clear()` and then
`Base.metadata.drop_all()`. `drop_all` computes its order from whichever tables
are registered *at that moment* — which, after `clear()`, is the auth tables
alone. Any application table still physically present and still holding a
foreign key into `auth_user` makes dropping it impossible:

```
asyncpg.exceptions.DependentObjectsStillExistError: cannot drop table auth_user
because other objects depend on it
DETAIL: constraint accounts_profile_user_id_fkey on table accounts_profile ...
```

**It was invisible while the downstream project had no table referencing `auth_user`, and
appeared the moment Stage 1 added three** (`orgs_membership`,
`orgs_organisation`, `accounts_profile`). One task reported a green suite and
the next full run produced 247 errors, with no code change in between — the
bug is state- and order-dependent, which is the worst way for a fixture fault
to behave.

Fixed in `app/auth/tests/conftest.py` by using `DROP SCHEMA public CASCADE`
followed by `CREATE SCHEMA public`, which is what the downstream project's own root conftest
had already adopted for exactly this reason. The database removes every object
regardless of what any metadata object currently knows about.

**For Djast:** a test fixture should never drop a schema through metadata it has
just emptied. Either drop the schema at the database level, or tear down before
`clear()` rather than after. Any project whose models reference `auth_user` —
which is most of them — hits this the moment it adds its second app.

## 3. `clear_mappers()` and `Base.metadata.clear()` unmap *every* model, irreversibly

**Severity: any application model becomes unusable after one framework test runs.**
This is the most consequential of the six, and it is a design issue rather than a typo.

Both calls are global. The fixtures above use them to redefine `User`, but they also unmap
every model any other app has registered, and nothing restores them. Proven with a throwaway
model in a non-auth module:

```
BASELINE tables:            [... 'auth_user', 'tests_probe_thing']
AFTER the auth fixture ran: [... 'auth_user']        <- gone, permanently
MAPPER BROKEN: NoInspectionAvailable
QUERY BROKEN:  TypeError 'name' is an invalid keyword argument for ProbeThing2
```

pytest collects directories alphabetically, so `admin/` and `auth/` run before most
application packages. From that point on, an application model's table is missing from
`Base.metadata` (so `create_all` never creates it) and the class cannot even be constructed.

**What we did:** ordered our own tests before the framework's with a
`pytest_collection_modifyitems` hook, plus a guard that fails with a diagnosis if the ordering
is ever defeated. That works but is a workaround: it makes correctness depend on collection
order, which rules out `pytest-xdist` and makes `-k` and `--lf` hazards.

> **Fixed, 2026-09-17 — see §10.** The suggestion below is what was built:
> `djast/db/testing.reset_declared_in()`. §10 has the working code, the measurement
> (64 errors in the admin suite, which is what made this urgent rather than theoretical)
> and the two things that turned out not to be problems.
>
> The collection-order workaround stays in place regardless. It is no longer holding the
> mappers together, but it is still holding the **schema** together: the framework's
> fixtures drop and rebuild the whole schema per test, and the downstream project's `db_engine` builds
> its own once per session, so the two must not interleave. Verified by disabling the
> ordering hook: 33 failures, none of them about mappers.

**Suggested fix, in the framework:** remove only what is being redefined rather than
everything. `Base.metadata.remove(table)` is public API and can drop just the auth tables.
The `clear_mappers()` call is harder — SQLAlchemy has no clean public per-class unmapping —
so the better shape may be to stop reloading modules at all: parametrise the User model
through a fixture that builds both classes once, rather than redefining them per test.

---

## 4. The test engine's `db_engine` fixture does no schema management, which is right — but nothing says so

**Severity: low on its own; caused a full-suite break when we changed it.**

The shipped `conftest.py` builds an engine and nothing else; every fixture creates and drops
its own schema. We added `drop_all`/`create_all` to `db_engine` for our own tests' benefit,
and that was harmless right up until one of our models gained a foreign key to `auth_user`.
Then a framework test began with our tables present, its own fixture cleared the metadata down
to the auth tables, and its `drop_all` tried to `DROP TABLE auth_user` while our table still
referenced it — `DependentObjectsStillExistError`, 251 errors.

Nothing in the template warns that `db_engine` is deliberately schema-free. A one-line
docstring saying "each fixture manages its own schema; do not add DDL here" would have saved
a full debugging cycle.

---

## 5. `Enum` columns without `create_constraint=True` emit no CHECK constraint

**Severity: silent — the column is unconstrained and nothing says so.**

Not a defect in Djast's own code, but a trap the framework's docs could warn about, since
`Model.get_schema()` encourages leaning on the declarative layer. SQLAlchemy has defaulted
`create_constraint` to `False` since 1.4, so:

```python
Enum(Role, native_enum=False, length=16, validate_strings=True)
```

produces a plain `VARCHAR` with **no** constraint. We only caught it by querying
`pg_constraint` after applying the migration — `makemigrations` reported success and the
generated file looked right.

Also worth documenting: SQLAlchemy persists enum **member names** by default, so a
`StrEnum` whose values are lowercase stores `'CLIENT'`, not `'client'`. Add
`values_callable=lambda c: [m.value for m in c]` to store the values. Anything reading the
column outside the ORM — a report, an export, an admin filter — will expect the values.

---

## 6. The template's fallback `SECRET_KEY` is publicly known and fails open

**Severity: high for any deployment that forgets to set one.**

`djast/settings.py` ships a hardcoded `SECRET_KEY` default. It is identical in every project
generated from the template, so it is public by construction. A deployment that omits the
environment variable signs JWTs with it **and works perfectly** — there is no symptom.

**Fix** — refuse to start when it is still the default and `DEBUG` is off:

```python
_TEMPLATE_DEFAULT_SECRET_KEY = "..."   # the shipped constant

    if not self.DEBUG and self.SECRET_KEY == _TEMPLATE_DEFAULT_SECRET_KEY:
        raise RuntimeError(
            "SECRET_KEY is still the template default. Set a unique SECRET_KEY "
            "before running with DEBUG=0 — generate one with: "
            'python -c "import secrets; print(secrets.token_urlsafe(64))"'
        )
```

Gate it on the **value**, not on whether the variable was set: a deployment that deliberately
re-set it to this exact string is equally compromised.

---

## 7. `auth_backend.redis_client` is a module-level asyncio client — reused across pytest-asyncio's per-test event loops, it fails closed on a valid token

**Severity: silent and intermittent — a correctly-signed, unexpired token gets "Invalid credentials" in
alternating test runs, for reasons nothing in the failing test can see.**

`auth/utils/auth_backend.py` does, at import time:

```python
redis_client = redis.from_url(settings.REDIS_URL, encoding="utf-8", decode_responses=True)
```

one client, module-level, imported once per process. `TokenBlacklist.is_blacklisted` uses it to check a
token's jti/user against the blacklist, and answers any exception from that check with
`settings.FALLBACK_IS_BLACKLISTED` — `True` by design, a deliberate fail-closed choice this is right to
keep.

pytest-asyncio gives each test function its own event loop. `redis.asyncio`'s connection pool opens its
actual socket connections lazily, bound to whichever loop is running at that moment. The first test to
touch the blacklist opens a connection on loop A; the next test runs on loop B and reuses the same pooled
connection object, which raises (cross-loop `Future`/socket errors). That raise is swallowed by
`is_blacklisted`'s `except Exception`, so a perfectly valid access token is rejected as blacklisted —
in whichever test happens to run right after one that touched Redis, which looks like flakiness with no
pattern.

**Reproduces** by running any two tests back to back that both authenticate via a real token without
reloading `auth.utils.auth_backend` between them (the vendored `auth/tests/` fixtures happen to dodge
this because their mode-switching fixtures `importlib.reload()` the whole module per test, which
recreates the client fresh each time — masking the defect rather than avoiding its cause).

**What we did (application-level, not a framework change):** an autouse pytest fixture
(`app/conftest.py::_redis_lifecycle` in this project) that disconnects `auth_backend.redis_client`'s
pool before and after every test not belonging to the vendored auth/admin suites, so its next command
reconnects on whichever loop is actually running. This does not touch `FALLBACK_IS_BLACKLISTED` — a
token Redis genuinely cannot check must still be rejected in production; the fix only stops the check
from spuriously failing inside tests.

**Suggested fix, in the framework:** don't hold a bare asyncio client at module scope at all. Either
(a) resolve the client through a request-scoped dependency (mirroring `get_async_session`), so its
lifetime is tied to something that already gets recreated correctly per request/per test, or (b) key a
small cache of clients by `id(asyncio.get_running_loop())` and rebuild on a miss. Either removes the
assumption — true in production, false under pytest-asyncio — that the process only ever runs one event
loop over its lifetime.

---

## 8. The Taskiq worker loads only `djast.tasks`, so every app's background work silently never runs

**Severity: product-breaking, and invisible to the test suite.**

The template's compose files start the worker as:

```
command: ["taskiq", "worker", "djast.taskiq:broker", "djast.tasks"]
```

Taskiq registers a task when the module defining it is **imported**. The worker
imports only `djast.tasks`, so a task defined in `<app>/tasks.py` — which is
exactly where `CLAUDE.md` tells you to put it — is never registered. Enqueuing
it succeeds; the worker then logs

```
task intake.tasks:prepare_upload_task is not found
```

and the work never happens. In the downstream project this meant **no uploaded photograph
was ever processed**: every upload sat in "processing" forever.

**Why no test caught it.** Tests use `InMemoryBroker` via `_reset_broker()`, and
the test process imports the app's modules itself, so the task is always
registered under test. The failure exists only where the worker is a separate
process — that is, everywhere real. Eight apps in this project have a
`tasks.py`; one was loaded.

**It was found by a person using the product**, not by the suite: a worker
building the intake screens noticed uploads never left "processing" and read the
container logs.

**Repair applied here:** every app's task module is named in the worker command,
in all three compose files.

**For Djast:** this should not be a list a developer maintains. The framework
already auto-discovers each app's `setup_app` hook at startup; task modules want
the same treatment — import `<app>/tasks.py` for every installed app when the
broker starts. Failing that, the template's worker command should at minimum
carry a comment saying that a new app's tasks must be added to it, and
`startapp` should print the reminder when it scaffolds a `tasks.py`. A
convention that silently does nothing is worse than no convention.

## 9. A taskiq worker's spawned child cannot import the application, so tasks silently never run

**Severity: product-breaking, and the second of its kind in this file.**

Section 8 records that the worker imported only `djast.tasks`, so app tasks were
never registered. Fixing that exposed the next layer: taskiq **spawns child
processes** to execute tasks, and a spawned child does not inherit the parent's
implicit working-directory entry on `sys.path`. A lazy import inside a task body
then raises:

```
ModuleNotFoundError: No module named 'catalogs'
```

The task fails, the broker records the failure, and nothing visible happens.

**What it cost here.** PRD §6.5.5 requires a stale-upload sweeper so nothing is
"left spinning". That sweeper has **never executed** in this deployment. It was
written, tested, registered, and dead — found only because the exports task hit
the identical wall with its own expiry sweeper and traced it rather than working
around it.

**Repair applied here:** `PYTHONPATH: /app` on the worker and scheduler services
in all three compose files.

**For Djast:** the template ships the worker and scheduler without it, so every
project built from the template has this latent, and only notices when a task
body imports something lazily — which the framework's own conventions encourage,
since eager imports at module scope create cycles. Set `PYTHONPATH` in the
template's compose files, or have the worker entrypoint insert the app root on
`sys.path` explicitly.

**The pattern worth naming.** Both this and §8 are failures that **no test can
see**, because the test process imports the application itself and runs tasks on
an in-memory broker. The suite is green and the feature does not exist. Anything
whose correctness depends on a *separate process* needs a check that runs in that
process.

## 10. The auth and admin fixtures destroy every application model, which makes the admin panel unusable for the project that generated it

**Severity: the admin panel — the framework's headline feature — cannot hold a single application
model without breaking the framework's own test suite.** This is §3 seen from its consequence, and
it is worth its own entry because §3's suggested workaround (ordering the application's tests first)
does not solve it.

`admin/tests/test_views.py::admin_client`, and the four auth fixtures §1 and §2 name, all do:

```python
    clear_mappers()
    Base.metadata.clear()
    importlib.reload(auth.models)
    ...
    importlib.reload(admin.registry)
```

The first two calls are global. They unmap **every** model in the process, not just the auth models
the fixture is redefining, and the damage is worse than §3 recorded: `clear_mappers()` removes the
class instrumentation entirely, so an application model afterwards has **no `__table__` at all** and
cannot even be constructed:

```
>>> clear_mappers(); Base.metadata.clear()
>>> orgs.models.Organisation.__table__
AttributeError: type object 'Organisation' has no attribute '__table__'
```

`importlib.reload(admin.registry)` then re-runs the registry, which introspects every registered
model. For the four auth models that is fine — they were just redefined. For any application model
it raises, because the class it is holding is a shell.

**Measured here:** registering one downstream model produced **64 errors** in
`admin/tests/test_views.py`. Registering none is the only configuration in which the framework's own
test suite passes — which means the shipped state of a generated project is an admin panel with the
framework's four auth models on it and nothing of the project's own. A team following
`CLAUDE.md`'s "Register models in `admin/registry.py`" hits this on their first model.

Ordering the application's tests before the framework's (§3's workaround) does not help. The
registry is a **module-level** side effect: it runs on import, long before any test, and it runs
again on every `importlib.reload` inside the fixture.

**Fix — unmap only what is being redefined.** A new module, `djast/db/testing.py`:

```python
def reset_declared_in(*module_names: str) -> None:
    """Unmap every mapped class declared in ``module_names``; leave the rest alone."""
    wanted = frozenset(module_names)
    removed = []
    for mapper in list(Base.registry.mappers):
        cls = mapper.class_
        if cls.__module__ not in wanted:
            continue
        manager = manager_of_class(cls)
        if manager is None:
            continue
        table = manager.mapper.local_table if "mapper" in manager.__dict__ else None
        Base.registry._managers.pop(manager, None)
        Base.registry._dispose_manager_and_mapper(manager)   # the per-class half of registry.dispose()
        if table is not None:
            removed.append(table)
    for table in removed:
        if Base.metadata.tables.get(table.name) is table:
            Base.metadata.remove(table)
```

and, in each fixture, `clear_mappers(); Base.metadata.clear()` becomes
`reset_declared_in("auth.models")`.

`registry._dispose_manager_and_mapper` is the per-class body of the loop inside
`registry.dispose()`, so this is the framework using SQLAlchemy's own teardown one class at a time
rather than all at once. It is private API; if that is unacceptable upstream, the better shape is
the one §3 already suggests — stop reloading modules and parametrise the `User` model through a
fixture that builds both classes once.

**Two things that turn out not to be problems**, both checked rather than assumed:

* **Foreign keys pointing into the removed tables re-resolve by themselves.** `ForeignKey.column` is
  memoised, so an application table that had already resolved `auth_user.id` could in principle be
  left referencing a `Table` no longer in the metadata — and `create_all` derives its ordering from
  exactly those references. `MetaData.remove` puts them back on the pending list keyed by name and
  the reload relinks them. Measured across twenty tables, and a variant of the fix that also cleared
  the memo was indistinguishable under mutation, so it was removed rather than kept as a charm.
* **The fixtures' `create_all` now builds the whole schema rather than the auth tables alone**,
  because the application's tables stay registered. Harmless: 64 admin tests and 289 auth tests pass
  unchanged, and it is closer to what production runs.

**Also fixed in passing:** `djast/tests/test_health.py` called the same two functions while
redefining **no model at all** — it only rebuilds the router and the app. That was pure collateral
damage and the calls are simply gone.

---

## 11. `auth/utils/oauth.py` logs the provider's raw error text

**Severity: a log line an operator reads can contain whatever the provider put in its error.**

Both OAuth failure paths do:

```python
    except Exception as exc:
        logger.error(f"OAuth code exchange failed for {provider}: {exc}")
```

`exc` is either an `httpx` error — whose message contains the **entire request URL** — or an Authlib
`OAuthError`, whose text is chosen by the provider. This is the same shape as the finding that made
this project write `search/provider.py::_safe_reason`: there, `str(exc)` on a failed SerpAPI call
carried the API key verbatim, because SerpAPI accepts its key only as a URL parameter.

**Fix** — the exception's class name and the HTTP status, never its text:

```python
def _status_suffix(exc: Exception) -> str:
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return f" (HTTP {status})" if status is not None else ""

    logger.error(
        "OAuth code exchange failed for %s: %s%s",
        provider, type(exc).__name__, _status_suffix(exc),
    )
```

Worth a general rule in the template: **no `except` block anywhere in the framework should
interpolate an exception into a log message.** `logger.exception(...)` with a fixed message is fine
— the traceback goes to the handler, not into the message — but an f-string carrying `{exc}` puts
whatever a third party chose into a line somebody may paste into a ticket.

---

## 12. `manage.py migrate` returns success when it has no migrations to run

**Severity: a deployment silently starts against the wrong schema.**

```python
if not alembic_ini.exists():
    print("Alembic not initialized. Run makemigrations first.")
    return          # <-- exit code 0
```

Both guards printed a line and **returned**, so the process exited 0 and every
caller was told the migration had succeeded — a shell script, a container
entrypoint, and in this project the advisory-lock gate written specifically to
make migrations run before the app serves traffic. The gate passed. The
application then started against a database whose schema did not match the
code.

It combined with a second fault to become real. The template's `.dockerignore`
excludes `migrations/` and `alembic.ini`, so **the production image shipped
without them** — a deliberate-looking exclusion that removes the only thing
keeping the schema in step with the code. Together: image has no migrations →
migrate prints and succeeds → app boots on an unmigrated database, with nothing
anywhere reporting a problem.

Found while writing the operator guide's deployment section, by someone reading
the Dockerfile and asking what the image actually contains. No test could see
it: tests run migrations from a source checkout.

**Repair applied here:** both guards raise `SystemExit` with a message naming
the likely cause (`.dockerignore` in a container, `makemigrations` in a new
project); `migrations/` and `alembic.ini` removed from `.dockerignore` with a
comment saying why.

**For Djast:** failing to migrate must fail. And the template should not
exclude migrations from the image it builds — if the intent was to keep a
source checkout tidy, that belongs in `.gitignore`'s territory, not in what
ships.

## Also worth knowing

- **`copier.yml` excludes `migrations/` and `alembic.ini`.** That is right for the template's
  own repository, but a generated project needs them tracked — a production deploy runs
  `migrate` and never `makemigrations`. Worth a note in the quick-start.
- **The generated `docker-compose.yaml` maps the app to host port 8001**, while the generated
  `README.md` and `admin/frontend/vite.config.ts` both point at 8000. One of the three is
  wrong out of the box.
- **`httpx` logs every request at INFO, including the full URL.** Any project putting an API
  key in a query string (SerpAPI does) publishes it the moment someone raises log verbosity.
  A line in the docs about clamping `logging.getLogger("httpx")` would be cheap.
