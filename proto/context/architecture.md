# Architecture — Djast

> Snapshot 2026-12-01 (source: codebase scan); docs location updated 2026-12-07 (DEC-015); template folder and answers file updated 2026-12-08 (DEC-016). Refresh after structural changes.

Baseline stack: none set. **This file records the actuals.**

## Stack (actual)

- **Template engine:** Copier ≥ 9.0 (`copier.yml`, `_templates_suffix: ".jinja"`); 9.14.1 on the owner's host.
- **Runtime:** Python 3.12 (`python:3.12-slim`), FastAPI ≥ 0.135.1 < 0.150, Pydantic Settings 2, Granian 2 + uvloop.
- **Data:** SQLAlchemy 2 async + Alembic; asyncpg on Postgres 17 (dev and prod), aiosqlite optional.
- **Redis:** redis-py < 8 on Redis 8.0 — token blacklist, lockout, OAuth state, SlowAPI rate limits.
- **Tasks:** taskiq 0.12.1 + taskiq-redis ≥ 1.2.0 < 1.2.4 — a pinned pair, reasons in `app/requirements.txt`.
- **Auth and email:** PyJWT, Authlib (Google and GitHub OAuth, off by default), SlowAPI, fastapi-mail + Jinja2.
- **Admin frontend:** React 19, React Router 7, Vite 7, TypeScript 5.9, Tailwind 4. The built bundle (`admin/frontend/build_output/`) is committed and served.

## Layout

- **Repo root:** maintainer files — `copier.yml`, `Makefile`, `README.md`, `LICENSE.md` — Djast's user documentation (`docs/`, DEC-015), plus this workspace (`AGENTS.md`, `CLAUDE.md`, `proto/`). None of it ships: Copier renders only `template/` (`_subdirectory`, DEC-016).
- **`template/`** — rendered straight into the destination folder, which becomes the project:
  - `app/`
    - `djast/` — core: settings, CLI commands, database, health, rate limiting, taskiq
    - `auth/`, `admin/`, `templates/`
    - `conftest.py`, `main.py`, `manage.py`
  - `nginx/`
  - three compose files: dev, prod and Dokploy
  - `*.jinja` files, rendered at generation
  - `{{ _copier_conf.answers_file }}.jinja` → `.copier-answers.yml`, read by `copier update`
  - `_generate_secrets.py`, which the Copier task runs and then deletes: it creates `dev.env` from `dev.env.example` only when `dev.env` is missing

## Run / test / deploy commands

- `make dev` → test instance in `/tmp/djast-dev/MyProject`; `make clean` removes `/tmp/djast-dev`.
- `cd /tmp/djast-dev/MyProject && docker compose up --build` — services: `db`, `redis`, `app`, `taskiq-worker`, `taskiq-scheduler`.
- `docker compose exec app python -m pytest`, and again with `-e AUTH_USER_MODEL_TYPE=email`.
- Production: `docker-compose.prod.yml` (nginx TLS) or `docker-compose.dokploy.yml` (Traefik) — see `docs/production-deployment.md`.

## External services & APIs

Env var names only, from `app/djast/settings.py.jinja`:

- **Redis:** `REDIS_URL`, `RATE_LIMIT_REDIS_URL`, `TASKIQ_BROKER_URL`, `TASKIQ_RESULT_BACKEND_URL`
- **SMTP:** `EMAIL_BACKEND`, `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS`, `EMAIL_USE_SSL`
- **OAuth:** `OAUTH_GOOGLE_ENABLED`, `OAUTH_GOOGLE_CLIENT_ID`, `OAUTH_GOOGLE_CLIENT_SECRET`, `OAUTH_GITHUB_ENABLED`, `OAUTH_GITHUB_CLIENT_ID`, `OAUTH_GITHUB_CLIENT_SECRET`

## Data model (sketch)

- `auth/models.py`: `AbstractBaseUser` → `AbstractDjangoUser` (username) or `AbstractEmailUser`, chosen at build time by `AUTH_USER_MODEL_TYPE`; `EmailAddress`, `OAuthAccount`, `RefreshToken`.
- The concrete `User` is defined once, at the bottom of `auth/models.py`: it subclasses `AbstractEmailUser` when `AUTH_USER_MODEL_TYPE == "email"`, else `AbstractDjangoUser`.
- `admin/registry.py` registers `User` and `RefreshToken` with admin classes, and `EmailAddress` and `OAuthAccount` zero-config under "Auth". Apps register their own models in the same file.
- Apps add their own models; the truth is each app's `models.py`.
