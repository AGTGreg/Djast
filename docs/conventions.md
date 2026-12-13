# Conventions

How a Djast project is laid out and how code in it is written. This page is the
rulebook for anyone changing a Djast project, people and coding agents alike. A
generated project's `README.md` links to this page as it was at the commit the
project was generated from.

## Project Overview

A Djast project is a web application built on [Djast](https://github.com/AGTGreg/Djast), a FastAPI + SQLAlchemy framework that provides Django-like developer experience with FastAPI's async performance. Python 3.12, SQLAlchemy 2.0 async ORM, Pydantic 2.0 settings, Alembic migrations.

## Architecture

### Core Framework (`app/djast/`)

- **main.py** — App factory: `create_app()` sets up middleware (CORS, rate limiting), mounts the router with `APP_PREFIX`, and calls each app's `setup_app()` hook.
- **settings.py** — Centralized Pydantic `BaseSettings` config. All env vars, auth settings, CORS, rate limits defined here. Instantiated as singleton `settings`. Never hardcode values that could change per environment.
- **urls.py** — APIRouter aggregation point. All app routers are registered here.
- **database.py** — AsyncSession factory and `get_async_session` FastAPI dependency. Commits when the endpoint returns (before the response is sent), rolls back on exception. Views never manage transactions directly, except in the two cases named under session management below.
- **rate_limit.py** — SlowAPI rate limiter with Redis storage.
- **db/models.py** — ORM base classes: `Base` (auto-tablename from module + class in snake_case, e.g. `auth_user`; `AsyncAttrs`), `Model` (adds int PK, Manager, instance save/update/delete), `TimestampMixin`, `Manager` (Django-style async query API: `.get()`, `.filter()`, `.create()`, `.get_or_create()`, etc. — flushes but does NOT commit, the session dependency handles that).
- **db/engine.py** — `build_engine()` reads `settings.DATABASES` and constructs the async engine. PostgreSQL is configured in `dev.env` and in production; SQLite is available by setting `DB_ENGINE=sqlite`.
- **taskiq.py** — Taskiq broker with Redis backend and a retry middleware: a `retry_on_error=True` task waits `TASKIQ_RETRY_DELAY` × the retry number (capped, plus jitter) before it runs again. Import broker from here for task definitions. Define tasks in `<app>/tasks.py` using `@broker.task`, enqueue with `.kiq()`. Cron schedules via `schedule=[{"cron": "..."}]`. The worker finds tasks with `--fs-discover --tasks-pattern "*/tasks.py"` (in the compose files) — a task outside `<app>/tasks.py` is never registered. The worker and scheduler need `PYTHONPATH=/app` for lazy imports inside task bodies; do not remove it.
- **scheduler.py** — `TaskiqScheduler` for cron-based task scheduling. Runs as a separate process.
- **tasks.py** — Framework-level tasks (e.g., `send_email_task`). App-specific tasks go in `<app>/tasks.py`.
- **utils/email.py** — Async email API: `send_email()`, `send_template_email()`. Pluggable backends via `EMAIL_BACKEND` setting. Custom backends subclass `BaseEmailBackend` and implement `send_message()`. When `EMAIL_USE_TASKIQ=True`, emails are dispatched async via task queue.
- **utils/email_backends/** — `ConsoleEmailBackend` (dev default), `SMTPEmailBackend` (production, wraps fastapi-mail).
- **commands/** — CLI commands loaded dynamically by `manage.py` via `pkgutil`. Each module exposes a `run()` function. Add a new command by dropping a file in this directory.

### App Structure

Each app is a self-contained module with `models.py`, `views.py`, `schemas.py`, `utils/`, and `tests/`. New apps are scaffolded with `python manage.py startapp <name>` and registered in `djast/urls.py`.

### Auth Module (`app/auth/`)

- **models.py** — User model hierarchy: `AbstractBaseUser` → `AbstractDjangoUser`/`AbstractEmailUser` → `User`. `RefreshToken` model with rotation and blacklisting. `OAuthAccount` for social identities. `AUTH_USER_MODEL_TYPE` setting switches between username ("django") and email-based auth.
- **views.py** — Auth endpoints: signup, login, token refresh (rotation + replay detection), logout, change password, user info. OAuth endpoints: `GET /auth/oauth/{provider}/authorize`, `GET /auth/oauth/{provider}/callback`, `POST /auth/oauth/token`, `GET /auth/oauth/links`, `POST /auth/oauth/{provider}/link` (a logged-in user starts linking a provider), `DELETE /auth/oauth/{provider}/link`, `POST /auth/set-password`.
- **utils/auth_backend.py** — JWT generation, user creation, authentication logic.
- **utils/hashers.py** — Django-compatible async pbkdf2_sha256 password hashing.
- **utils/oauth.py** — OAuth2 social login (Google, GitHub) via Authlib. Redis-backed state tokens for CSRF. Authorization code exchange pattern. Toggled via `OAUTH_GOOGLE_ENABLED` / `OAUTH_GITHUB_ENABLED` (disabled by default).

### Admin Module (`app/admin/`)

Schema-driven back office for staff users. React SPA frontend (Vite + TypeScript + Tailwind) served from `admin/frontend/build_output/`. The `setup_app()` hook mounts the built SPA at `/admin` via `SPAStaticFiles`. Backend API endpoints in `admin/views.py` provide CRUD operations driven by model schema introspection.

### CSRF Protection

Opt-in double-submit cookie pattern. Not enforced globally (Bearer token auth is immune). Endpoints authenticating via cookies add `Depends(csrf_protect)`. `set_csrf_cookie` and `csrf_protect` protect endpoints your app adds that authenticate with a cookie; the cookie path is `/`. Protected endpoints require a matching `X-CSRF-Token` header.

## Coding Guidelines

This is a Djast project — all code must be async, performant, secure, easy for developers to use, and clean.

### Creating Apps, Migrations & Schema Changes

Djast provides Django-style management commands via `manage.py`. All commands run inside the app container: prefix each with `docker compose exec app`.

**Creating a new app:**

```bash
python manage.py startapp <name>
```

The name must be a Python identifier that does not match a module the project imports: the standard library (`email`, `json`), an installed package (`redis`), or a file in `app/` such as `main`. `startapp` refuses such a name, because the app folder would hide that module for the whole project.

This scaffolds a new module with `models.py`, `views.py`, `schemas.py`, `utils/`, and `tests/`. After creating the app, register its router in `djast/urls.py`:

```python
from <name>.views import router as <name>_router
api_router.include_router(<name>_router, prefix="/<name>", tags=["<name>"])
```

**Generating migrations** (after adding or modifying models):

```bash
python manage.py makemigrations           # Auto-generate with default message
python manage.py makemigrations "add foo"  # Custom migration message
```

`makemigrations` asks before it rewrites a drop-and-add as a rename and before it
keeps a migration that drops a table or column. With no input to read it deletes
the new migration and exits with an error. For a scripted run, pipe the answers:
`printf 'y\n' | docker compose exec -T app python manage.py makemigrations`.

**Applying migrations:**

```bash
python manage.py migrate
```

Always generate and apply migrations whenever models change. Run the full test suite afterwards to verify nothing broke.

**Commit `migrations/` and `alembic.ini`.** Production runs `migrate`, never `makemigrations`, so the migration history must be in the repository and in the image. Never add them to `.gitignore` or `.dockerignore`.

**Check that models and migrations agree before you commit:** `docker compose exec app alembic check` prints `No new upgrade operations detected.`, or exits non-zero and names the change that still needs `makemigrations`. Production's `migrate` applies the committed migrations only and does not run this check.

### Registering Models in Admin

Register models in `admin/registry.py`. Zero-config: `site.register(MyModel, "AppName")`. For control, use a `ModelAdmin` subclass:

```python
from admin.registry import ModelAdmin, site
from myapp.models import Article

@site.register(Article)
class ArticleAdmin(ModelAdmin):
    app_name = "Blog"
    list_display = ("id", "title", "status", "created_at")
    search_fields = ("title", "status")
    exclude_fields = {"internal_notes"}
    field_options = {"status": ["draft", "published", "archived"]}
```

Options: `app_name` (sidebar group), `list_display` (list columns), `search_fields`, `exclude_fields`, `field_options` (renders select dropdowns). Columns typed with a Python `Enum` become selects automatically — `field_options` is only needed to narrow them. User models hide the password field automatically and show a password-change action instead. See [Admin Panel](admin.md) for full details.

### Serving an SPA from an App

Define a `setup_app(app: FastAPI)` hook in the app's `__init__.py` — it's auto-discovered at startup. Build the frontend into `<app>/frontend/build_output/` and commit it: the image has no Node build step, so a deploy ships only what git tracks. Mount it with `SPAStaticFiles`:

```python
from djast.utils.staticfiles import SPAStaticFiles
app.mount("/myapp", SPAStaticFiles(directory=str(build_dir), html=True), name="myapp-spa")
```

SPA routes live at their own top-level prefix (e.g., `/myapp`). API routes live under `APP_PREFIX` (e.g., `/api/v1/myapp/`). These don't conflict. The SPA mount claims its entire prefix — no API endpoints, WebSockets, or SSE under it. See [Building an SPA](building_an_spa.md) for the full hook and gotchas (overlapping prefixes, production, media files).

### DRY (Don't Repeat Yourself)

- Extract repeated logic into reusable functions or classes. If you write similar code more than once, abstract it.
- Prefer the Manager pattern (`Model.objects(session)`) for database queries. When a use case doesn't fit the Manager (e.g., complex joins, performance-critical raw queries), either extend the Manager with a new method or use SQLAlchemy directly — whichever is more maintainable, performant, and secure.
- Shared logic belongs in `utils/` within the relevant app module. If logic is used across multiple apps, place it in `djast/utils/`.
- Reuse `TimestampMixin` for any model needing created/updated timestamps. Prefer `Model.get_schema()` to auto-generate Pydantic schemas from models. When `get_schema()` doesn't fit the use case (custom validation, nested schemas, computed fields), either extend `get_schema()` or write a manual Pydantic schema — whichever better serves maintainability, performance, and security.
- Centralise configuration in `djast/settings.py` — never hardcode values that could change per environment.
- Reuse FastAPI dependencies for cross-cutting concerns (auth, sessions, rate limiting) instead of duplicating checks in each view.

### Separation of Concerns

- Each module, class, and function should have one clear responsibility. If you can't describe what it does in one sentence, it's doing too much.
- **models.py** — Data layer only: SQLAlchemy models, relationships, model-level validation. No HTTP or request logic. A `models/` package works too, if its `__init__.py` imports its submodules; its tables still take the app prefix. `makemigrations` stops if an app's models fail to import.
- **views.py** — Thin request handlers: parse input, call business logic, return response. Keep complex logic out of views.
- **schemas.py** — Pydantic models for request/response serialization. No business logic or database access.
- **utils/** — Business logic, helpers, and integrations. This is where domain logic lives when it doesn't belong in models or views.
- Keep database session management in FastAPI dependencies (`get_async_session`), not manually in views or utils. The exception is code that runs after the response (a `BackgroundTasks` function, a streaming body, an endpoint that uses `yield`): the request's session is already committed and closed by then, so it opens its own with `djast.database.async_session_factory()` and commits it itself ([Models → Sessions](models.md#sessions)). The other exceptions are a write that must survive an error response, such as a security revocation (the dependency rolls back on any exception, so that code commits the session itself before raising), and a commit just before `.kiq()` when the task reads what the view wrote ([Taskiq](taskiq.md#calling-tasks-from-views)).
- Don't mix transport concerns (HTTP status codes, request parsing) with domain logic. A utility function should not know it's being called from an endpoint.

### Performance & Async

- Always use `async def` for endpoints and any function that touches the database or I/O.
- Never call blocking/sync I/O inside async functions — it blocks the event loop. Use async libraries or run sync code in an executor.
- Prefer bulk operations (`bulk_create`, batch queries) over loops with individual DB calls.
- Use `await` on lazy-loaded relationships (`AsyncAttrs`) — never trigger implicit sync loads.

### Security

- Validate and sanitise all user input at the boundary (Pydantic schemas, FastAPI dependencies).
- Never expose internal errors, stack traces, or database details in API responses.
- Use parameterised queries (SQLAlchemy handles this) — never interpolate user input into SQL.
- Apply rate limiting to all public-facing endpoints, especially auth-related ones.
- Keep secrets in environment variables, never in code. Reference them through `settings`.
- Log email failures by exception type and traceback frames, never by the exception text; an SMTP server can quote a recipient address.

### Maintainability & Clean Code

- Type-hint all function signatures (parameters and return types).
- Use `async`/`await` consistently — never mix sync DB calls with async session code.
- Prefer early returns over deeply nested conditionals.
- Name variables and functions descriptively — avoid single-letter names outside of comprehensions.
- Keep functions focused on a single responsibility. If a function does multiple unrelated things, split it.
- Write code for the next developer: favour readability over cleverness. If a pattern needs explanation, add a brief comment on *why*, not *what*.
- When adding new features, follow the existing module structure (`models.py`, `views.py`, `schemas.py`, `utils/`). Consistency across apps makes the framework easy to learn.

## Development Workflow

- **Read the existing code** in the affected modules before making changes.
- **Write tests first or alongside the feature** — tests go in `<app>/tests/`. Every new endpoint needs at least: a success case, an auth/permission failure case, and an invalid input case. Every utility or model method needs unit tests covering expected behaviour and edge cases.
- **Run the smoke tests with your app's tests after every change** ([Testing → Smoke tests](testing.md#smoke-tests)), and **the full test suite before considering work done**, once per auth mode:
  ```bash
  docker compose exec app python -m pytest
  docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest
  ```
- **Generate and apply migrations** if models changed: `python manage.py makemigrations && python manage.py migrate`
- **Start the dev server** (`fastapi dev main.py`) and verify end-to-end. Docker: `docker compose up --build`.

Testing rules and fixtures: [Testing](testing.md).

### Dependencies

`app/requirements.txt` holds the version ranges the app supports. `app/constraints.txt` holds the exact version of every installed package; the image installs from both. Commit the two files together.

- **Add a package:** add it to `requirements.txt`, rebuild (`docker compose up --build`), run the tests, then freeze:
  ```bash
  docker compose exec -T app pip freeze > app/constraints.txt
  ```
  If pip reports a conflict with a pinned version, upgrade instead.
- **Upgrade, or after a `copier update` conflict in `constraints.txt`:** empty the file (`: > app/constraints.txt`), rebuild with `docker compose build --no-cache app`, start it, run the tests, then freeze as above.
- **The image has no compiler.** If pip cannot build a package that has no wheel, add this line before the `pip install` line in `app/Dockerfile`:
  ```dockerfile
  RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
  ```
