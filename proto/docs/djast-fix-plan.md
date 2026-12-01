# Djast fix plan

**Date:** 2026-09-23 · **Status:** done — executed in PR #6 (merged 2026-10-08). Source report: [djast-framework-repairs.md](djast-framework-repairs.md).

Derived from `djast-framework-repairs.md` (a report written by agents building a
product on a generated Djast project). Every claim in that report was re-checked
against this repository before landing here: file and line references below point
at current `master`, and the behavioural claims were reproduced in the
`djast-app:latest` image (SQLAlchemy 2.0.48, taskiq 0.12.1).

Three of the report's claims did not survive that check. They are recorded at the
bottom under **Rejected** and under **Corrections**, so nobody re-litigates them.

Work is ordered. Stage A items are independent of each other and of Stage B.
Stage B is the one real design change and should land on its own branch.

---

## Stage A — independent fixes

### A1. Taskiq worker never loads app tasks

**Report §8. Product-breaking, invisible to the suite.**

`CLAUDE.md.jinja:20` tells developers to define tasks in `<app>/tasks.py`, and
`startapp` scaffolds that file. The worker imports only `djast.tasks`, so those
tasks are never registered. Enqueuing succeeds; the worker logs
`task <app>.tasks:<name> is not found` and the work never happens.

Present in all three compose files:

- `{{ project_pascal }}/docker-compose.yaml:60`
- `{{ project_pascal }}/docker-compose.prod.yml:82`
- `{{ project_pascal }}/docker-compose.dokploy.yml:112`

**Fix.** Do not write discovery code — taskiq already has it. Replace the worker
command in all three files:

```yaml
command: ["taskiq", "worker", "djast.taskiq:broker",
          "--fs-discover", "--tasks-pattern", "*/tasks.py", "djast.tasks"]
```

Use `*/tasks.py`, not taskiq's default `**/tasks.py`: one level matches the
documented `<app>/tasks.py` convention exactly and keeps the glob off
`node_modules` and `migrations/`.

The scheduler (`docker-compose.yaml:75` and siblings) takes the same treatment —
`taskiq scheduler` accepts `--fs-discover` and `--tasks-pattern` with identical
semantics, and a cron task in an app module is just as invisible today.

**Check.** Define a task in a scaffolded app, enqueue it, confirm the worker log
shows `Importing tasks from module <app>.tasks` and the task runs.

---

### A2. Worker child cannot import the application at run time

**Report §9. Product-breaking.**

A task body that imports lazily raises `ModuleNotFoundError` inside the worker.
The template ships no `PYTHONPATH`, so this is latent in every generated project.

**Fix.** Add to the `taskiq-worker` and `taskiq-scheduler` services in all three
compose files:

```yaml
environment:
  PYTHONPATH: /app
```

**Why, precisely** — the report's stated cause is wrong and the correct one
matters, because someone disproving the wrong cause may revert the fix. See
**Corrections** below. The fix itself is right either way.

**Check.** A task whose body does a lazy import of an app module must execute
without `ModuleNotFoundError`.

---

### A3. `migrate` reports success when it has not migrated

**Report §12. A deployment silently starts against the wrong schema.**

`{{ project_pascal }}/app/djast/commands/migrate.py:16` and `:20` both `return`
after printing, so the process exits 0. Every caller — shell script, container
entrypoint, an advisory-lock gate — is told the migration succeeded.

**Fix.** Both guards raise instead:

```python
raise SystemExit(
    "Alembic not initialized: alembic.ini not found. "
    "In a container this usually means it was excluded from the image; "
    "in a new project, run `manage.py makemigrations` first."
)
```

`SystemExit` with a string message prints to stderr and exits 1.

---

### A4. Migrations never reach the image, or the repository

**Report §12, second half. Worse than the report states.**

The report names `.dockerignore`. The deeper fault is that the *generated
project's own* `.gitignore` excludes them, so a project's migrations are never
committed in the first place:

- `{{ project_pascal }}/.gitignore:271-272` — `migrations/`, `alembic.ini`. **Remove both.**
- `{{ project_pascal }}/app/.dockerignore:11-12` — same two lines. **Remove both.**
- `copier.yml:13-14` — same two entries. **Keep.** Excluding them from *template
  generation* is correct; the template has no migrations to hand over.

Chain as it stands: project never commits migrations → image ships without them
→ `migrate` prints and exits 0 (A3) → app boots on an unmigrated database, with
nothing reporting a problem. `docs/production-deployment.md:74` instructs
operators to run exactly that command.

Add a comment at each removal saying why, so the lines do not come back.

---

### A5. `SECRET_KEY` fails open

**Report §6. High severity for any deployment that misses a manual step.**

Three paths reach a publicly-known key:

1. `{{ project_pascal }}/app/djast/settings.py.jinja:44` — a hardcoded literal,
   byte-identical in every generated project.
2. `{{ project_pascal }}/prod.env.example.jinja:12` — ships
   `"CHANGE-ME-generate-a-secret-key"`. `_generate_secrets.py` rewrites **dev.env
   only**; `prod.env` is created by hand (`docs/production-deployment.md:44`,
   `cp prod.env.example prod.env`) and filled in by hand. Missing that step is the
   whole failure mode.
3. `Settings` declares no `model_config`/`env_file`, so pydantic-settings reads
   the process environment only. Anything run outside compose falls back to (1).

**Fix.** Reject all three values in `Settings.model_post_init`:

```python
_KNOWN_BAD_SECRET_KEYS = frozenset({
    "2+^*y!+gh)!w_ef$bn#*hal2tr#1+e_&iho)&c$fjs-u1n3=j6",  # settings.py default
    "CHANGE-ME-generate-a-secret-key",                      # prod.env.example
    "GENERATE_ME",                                          # dev.env pre-copier
})
```

Two rules, both deliberate:

- **Gate on the value, not on whether the variable was set.** A deployment that
  re-set it to this exact string is equally compromised.
- **Do not gate on `DEBUG`.** `DEBUG` defaults to `True`
  (`settings.py.jinja:18`), so a container started without an env file would skip
  the check — precisely the case worth catching. Refuse unconditionally; that
  also catches a developer who never ran the copier task.

Error message should carry the generator:
`python -c "import secrets; print(secrets.token_urlsafe(64))"`.

**Same shape, one file over.** `prod.env.example.jinja:22` and `:27` ship
`DB_PASSWORD`/`POSTGRES_PASSWORD` as `"CHANGE-ME-use-a-strong-password"`, filled
in by the same manual step. Miss it and the production database runs with a
password published in the template. Lower blast radius — `docker-compose.prod.yml`
only `expose`s Postgres, it does not publish the port — but the guard is nearly
free, so reject these two defaults alongside the key.

---

### A6. Auth test fixtures hold a session open across schema teardown

**Report §1. Blocks the whole suite — on PostgreSQL.**

Four fixtures build an `AsyncSession`, hand it to the app via
`dependency_overrides`, drive HTTP requests through it, then call `drop_all()` on
a second connection from the same engine without releasing the first. The session
sits idle-in-transaction holding `ACCESS SHARE`; `DROP TABLE` wants
`ACCESS EXCLUSIVE` and blocks indefinitely. No traceback — the suite hangs.

- `app/auth/tests/conftest.py:90` (`auth_client`)
- `app/auth/tests/test_oauth.py:92` (`oauth_client`), `:144` (`oauth_disabled_client`)
- `app/auth/tests/test_rate_limit.py:70` (`rate_limit_client`)

`admin_client` (`app/admin/tests/test_views.py:132`) already closes its session
first and is correct; use it as the model.

**Fix.** Release the session before teardown drops the schema:

```python
app.dependency_overrides.clear()
await db_session.rollback()          # add
async with db_engine.begin() as conn:
    await conn.run_sync(Base.metadata.drop_all)
```

**Scope note.** This is invisible under the shipped configuration, and that is
itself the thing worth fixing — see A8.

---

### A7. `create_all` keeps a stale table shape

**Report §2. Latent.**

The mode-switching fixtures call `create_all()`, which defaults to
`checkfirst=True`. Against a persistent database, a table named `auth_user` left
in the *other* mode's shape by a previous test causes the CREATE to be skipped
silently; the physical table keeps the wrong columns and every insert fails as an
opaque 500 from `signup`'s broad `except Exception`.

**Fix.** Drop before creating, in each of the four fixtures:

```python
async with db_engine.begin() as conn:
    await conn.run_sync(Base.metadata.drop_all)   # add
    await conn.run_sync(Base.metadata.create_all)
```

Targets: `conftest.py:76`, `test_oauth.py:79` and `:131`, `test_rate_limit.py:65`.

Note the ordering hazard the report's own follow-up records: `drop_all` computes
its order from whatever is registered *at that moment*. After
`Base.metadata.clear()` that is the auth tables alone, so an application table
still holding a foreign key into `auth_user` makes the drop impossible
(`DependentObjectsStillExistError`). Stage B removes `metadata.clear()` and with
it this hazard; until then, drop the schema at the database level rather than
through emptied metadata.

---

### A8. Framework tests never run against the database the template deploys

**Report §4, generalised.**

`{{ project_pascal }}/app/conftest.py` hardcodes a per-test in-memory SQLite
engine. `dev.env.jinja:26` sets `DB_ENGINE="postgresql"`, and production is
Postgres. So the framework's own suite never exercises the backend every real
project runs — which is the single reason A6, A7 and their whole class are
invisible until a project repoints `db_engine` itself.

**Fix, minimum.** Document the contract the report asked for. `db_engine` manages
no schema by design; every fixture manages its own. One docstring line, and it
prevents the failure the report describes (adding DDL there broke a full suite).

**Fix, worth considering.** Make the test engine URL configurable
(`TEST_DATABASE_URL`, defaulting to the current in-memory SQLite) so the suite
can be pointed at the compose Postgres service without editing `conftest.py`.
This is what turns A6/A7 from "latent" into "caught".

---

### A9. `is_blacklisted` swallows Redis failures with no trace

**Adjacent to report §7; this half is higher value than the half the report leads with.**

`app/auth/utils/auth_backend.py:406` answers any exception with
`settings.FALLBACK_IS_BLACKLISTED` (`True` — correct, keep it) and logs nothing.
In production a Redis outage therefore rejects every access token with zero
diagnostics.

**Fix.** `logger.warning("Blacklist check failed, failing closed: %s", type(exc).__name__)`
before the return. Do not change `FALLBACK_IS_BLACKLISTED`.

The report's own framing — a module-level `redis.asyncio` client
(`auth_backend.py:50`) reused across pytest-asyncio's per-test event loops — is
real, but production runs one loop per process, so it is a test artifact, not a
production bug. If it is addressed, resolve the client through a request-scoped
dependency mirroring `get_async_session`; that fits shapes the framework already
has. Lower priority than the logging line.

---

### A10. OAuth failure paths log raw exception text

**Report §11. Real, but lower severity than the report assigns.**

`app/auth/utils/oauth.py:262` and `:276` interpolate `{exc}` into a log line. For
an `httpx` error that text carries the request URL; for an Authlib `OAuthError`
it is text the provider chose.

**Fix.** Log the class name and HTTP status, never the text:

```python
def _status_suffix(exc: Exception) -> str:
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return f" (HTTP {status})" if status is not None else ""

logger.error("OAuth code exchange failed for %s: %s%s",
             provider, type(exc).__name__, _status_suffix(exc))
```

**Do not adopt the report's general rule** ("no `except` block anywhere in the
framework should interpolate an exception into a log message"). It is imported
from a different codebase, where an API key travelled in a URL query string.
Djast puts no secret in any URL — the httpx text here carries the provider's
public token endpoint. The blanket ban costs real debuggability for a risk this
framework does not carry. Fix these two sites; leave the rest.

---

### A11. Admin renders `Enum` columns as free text

**Report §5, reframed. The report filed this as a SQLAlchemy footgun and missed the Djast half.**

`admin/utils/registry.py:88` maps only `int`, `str`, `bool`, `float`; anything
else falls through to `"string"`. A column typed `Enum(Role)` has
`python_type == <enum 'Role'>`, so the admin gives a **free-text input for a
constrained column**. The `"select"` field type already exists and is reachable
only by hand-writing `field_options`.

Measured:

```
python_type: <enum 'Role'>
admin type:  string
```

**Fix** (~4 lines in `_resolve_admin_type`): if `col.python_type` is an
`enum.Enum` subclass, return `"select"` with options taken from the members.
Djast's pitch is Django-shaped conventions, and a Django developer expects
`choices` to produce a dropdown without extra configuration.

**Document** in `docs/models.md`, two SQLAlchemy defaults that bite here:

- `create_constraint` has defaulted to `False` since 1.4, so
  `Enum(Role, native_enum=False, length=16)` emits a plain `VARCHAR` with **no**
  CHECK constraint. Verified against the PostgreSQL dialect.
- SQLAlchemy persists enum **member names**, not values, so a `StrEnum` with
  lowercase values stores `'CLIENT'`. Add
  `values_callable=lambda c: [m.value for m in c]` to store the values — anything
  reading the column outside the ORM will expect them.

---

### A12. Frontend build tree ships in the production image

`{{ project_pascal }}/app/.dockerignore` excludes neither
`admin/frontend/node_modules/` nor the Vite cache, so both land in the image
built by `docker-compose.prod.yml`.

**Fix.** Add `admin/frontend/node_modules/` and `admin/frontend/.vite/`. Keep
`build_output/` — the app serves it.

---

### A13. README contradicts the template

`README.md:22` says "SQLite for dev, PostgreSQL for production".
`{{ project_pascal }}/dev.env.jinja:26` ships `DB_ENGINE="postgresql"`.

**Fix the README, not the env.** Postgres-by-default for dev is the right call —
it is what A8 is about.

---

## Stage B — `clear_mappers()` destroys every application model

**Report §3 and §10, which are one defect seen twice. The only genuine design fault in the report, and the highest-value fix in it.**

`clear_mappers()` and `Base.metadata.clear()` are both global. The mode-switching
fixtures use them to redefine `User`; they also unmap every model any other app
has registered, and nothing restores them. Reproduced directly:

```
BEFORE tables: ['app_thing', 'auth_user']
AFTER tables:  []
AppThing has __table__: False
construct BROKEN: TypeError 'name' is an invalid keyword argument for AppThing
inspect   BROKEN: NoInspectionAvailable
```

Fourteen call sites:

| File | Lines |
|---|---|
| `app/auth/tests/conftest.py` | 63-64, 96-97 |
| `app/auth/tests/test_oauth.py` | 66-67, 101-102, 118-119, 150-151 |
| `app/auth/tests/test_rate_limit.py` | 47-48, 76-77 |
| `app/admin/tests/test_views.py` | 101-102, 144-145 |
| `app/djast/tests/test_health.py` | 23-24, 53-54 |

**Why this is the priority.** `admin/utils/registry.py:187` reaches `sa_inspect()` (via `_get_pk_names`, `:95`)
eagerly at registration, and registration happens at *module import*. So
`importlib.reload(admin.registry)` inside the fixture introspects every
registered model — and any application model is by then a shell class with no
`__table__`. The consequence: **the admin panel cannot hold a single application
model without breaking the framework's own test suite.** `CLAUDE.md` tells every
developer to register models in `admin/registry.py`; they hit this on their
first one. The admin panel is the framework's headline feature.

Ordering the application's tests first does not help: the registry is a
module-level side effect that runs on import, before any test.

**Direction.** Do **not** adopt the report's `reset_declared_in()` helper. It
leans on `registry._dispose_manager_and_mapper`, private SQLAlchemy API, to
work around a problem the fixtures create for themselves. Take the report's own
second suggestion instead: **stop reloading modules.** Build both `User` variants
once and parametrise over them, so nothing needs unmapping and
`importlib.reload` disappears from the fixtures.

`app/djast/tests/test_health.py` is pure collateral — it calls both functions
while redefining no model at all, only rebuilding the router and app. Delete
those four lines outright; that one needs no redesign.

**Scope.** Roughly five fixtures. This is why it is its own stage.

**Check.** Register one application model in `admin/registry.py` and run the full
suite — `admin/tests/test_views.py` is the canary; the report measured 64 errors
there from a single registered model. Prove it against PostgreSQL, not the
shipped in-memory SQLite (A8).

---

## Rejected

**Report §5, as filed — "`Enum` without `create_constraint=True`".** The missing
CHECK is SQLAlchemy's documented default since 1.4 and Djast never constructs an
`Enum` anywhere, so nothing in the framework causes it. The report says as much
itself. Filed instead as A11, which is the part that *is* Djast's: the admin's
type mapping, plus the docs note.

**"The generated `docker-compose.yaml` maps the app to host port 8001, while
`README.md` and `vite.config.ts` point at 8000."** False on current `master`. All
three say 8001 — `docker-compose.yaml:40`, `README.md.jinja:13`,
`admin/frontend/vite.config.ts:13`. Already fixed before the report was written.

**"`httpx` logs every request at INFO, including the full URL."** True of httpx,
but Djast configures no logging at all — there is no `dictConfig`, no
`basicConfig`, nothing. There is no framework change to make. A docs note only,
and low priority given A10's finding that Djast puts no secret in a URL.

---

## Corrections to the source report

**§9's stated cause is wrong.** The report says taskiq "spawns child processes"
and "a spawned child does not inherit the parent's implicit working-directory
entry on `sys.path`". On Linux the default start method is `fork` — taskiq calls
`set_start_method("spawn")` only on darwin (`taskiq/cli/worker/run.py:192`) — so
children *do* inherit `sys.path`.

The actual cause is `taskiq.cli.utils.add_cwd_in_path`, a context manager that
inserts the working directory into `sys.path` and **removes it again in its
`finally`**. Both `import_object` and `import_tasks` use it. So imports at module
load time succeed and a lazy import inside a task body at run time fails.

`PYTHONPATH=/app` (A2) is the correct fix under either explanation. This is
recorded only so that disproving the spawn theory is not mistaken for disproving
the fix.

**§1 and §2 are invisible under the shipped configuration, not merely "invisible
on SQLite".** `app/conftest.py` builds a *fresh in-memory engine per test*, so
there is no second connection to block and no stale table to collide with. They
surface only once a project repoints `db_engine` at a persistent database. That
does not make them less worth fixing — it makes A8 the finding underneath both.

**§7's severity is test-scoped.** The cross-event-loop defect is real, but
production runs one event loop per process. The production-affecting fault next
to it is the silent `except` (A9).

**§11's severity is imported.** The rule it proposes came from a codebase where
an API key travelled in a URL query string. See A10.

---

## Goal check

None of Stage A or Stage B deviates from Djast's stated goals. Djast's contract
is Django's developer experience on FastAPI *without* abstracting FastAPI or
SQLAlchemy away. Every item here is template hygiene, a literal broken feature,
or a test fixture that damages the process it runs in. The single judgement call
is Stage B, which gives up `importlib.reload`-based mode switching in the test
suite — a change to how the framework tests itself, not to what it offers.
