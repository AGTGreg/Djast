# Djast fix plan — round 2

**Date:** 2026-12-03 · **Status:** active. The owner approved the plan on 2026-12-03 and took every decision below as recommended (DEC-007, DEC-008, DEC-009).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land the generic fixes a downstream project found while building on Djast `c89aadf`, so new projects start without them.

**Architecture:** Five stages. A is template generation and docs. B is settings defaults. C ports six ready patches for the admin and the API docs. D fixes the Dokploy compose file. E lists the items that need a design before any code.

**Tech Stack:** Copier 9, FastAPI, SQLAlchemy 2 async, slowapi, Starlette, React admin (Vite, Tailwind 4), Docker Compose, nginx.

**Spec (source report):** a downstream project's findings log, kept in the owner's private repo. It is summarised in OpenViking at `viking://resources/djast/djast-framework-traps.md`, which also names the report's file and the folder holding the patches. Finding ids (B = bug, Q = question, G = gap) are the report's own.

**What was checked on 2026-12-03:**
- The template code has not changed since `c89aadf`, only `copier.yml` has (`git diff --stat c89aadf HEAD`). So every template finding is still in the code as reported.
- **checked** means it was confirmed today in the code or by a test generate.
- **as reported** means: reproduce it first by writing the failing test, then fix it.
- P1–P6 were applied in this plan's order (P4, P2, P1, P3, P5, P6) to a clean worktree of `master` 6fd0517: all six apply.

## Decisions for the owner

Decided 2026-12-03: the owner took all six as recommended. Tasks that depend on a decision say so.

- **D1, branches (DEC-001):** one branch and one PR per task below. Recommended: each task already groups one coherent fix.
- **D2, G16, commit timing:** `get_async_session` commits after the response has gone out, so a client can get "201 Created" before the row exists. Recommended: Djast's own write endpoints use `Depends(get_async_session, scope="function")` and the docs teach it. The alternative is to change the docs only.
- **D3, G17, rate limits when Redis is down:** recommended: a `RATE_LIMIT_FAIL_OPEN` setting, on by default. With Redis down, rate-limited endpoints then work without limits instead of returning 500. A rate limit is a throttle, not an access check.
- **D4, G24, admin update method:** recommended: fix `docs/admin.md` to say PUT with the full record. The alternative is to add a real PATCH route with a partial schema.
- **D5, Q1, `dev.env` once it is git-ignored:** recommended: the template also writes `dev.env.example` with `GENERATE_ME` placeholders, which is committed. A teammate copies it to `dev.env` and fills it in. The settings guard already refuses `GENERATE_ME` at start-up (`app/djast/settings.py.jinja:15-22`).
- **D6, B1, project folder name:** recommended: fix the default expression and keep the question hidden. The alternative is to show the question.

**Execution order.** The tasks run as A1–A4, C1–C6, A5, B1, B2, D1. The patches go in before A5 and Stage B because P5 and P6 touch `admin/views.py` and `settings.py.jinja`, which those tasks also edit. Each task's branch stacks on the previous one, because every branch adds a worklog entry at the top of the same file. The PRs merge bottom-up with merge commits; a squash would break the stack.

## Global Constraints

- Edit the template under `{{ project_pascal }}/`, never the generated copy. Test on `make dev` (`/tmp/djast-dev`), run with `cd /tmp/djast-dev/MyProject && docker compose up --build`.
- Python, pytest and `manage.py` run in the generated instance's `app` container. Copier runs on the host.
- Every task ends green in both auth modes (`AGENTS.md` → "Working on the code"). Any task that touches the database also runs against Postgres (`docs/testing.md`).
- Public repo: no client names and no unpublished security weaknesses in code, commits or docs.
- Record every commit in `proto/WORKLOG.md` with its real short hash. There is no framework changelog (DEC-003).
- Release after Stages A–D merge: `v0.2.0` (DEC-005: new features, and changes new projects act on).

## Review Focus

1. A project name with inner capitals, hyphens or underscores ("MyAPI tool", "my-blog_app") gives a sane folder name and slug. Test in A2.
2. A teammate clones a generated project, which has no `dev.env`. They get a clear refusal at start-up, never a silent default. Test in A3.
3. The default name "My Project" still gives `MyProject/`, because `Makefile` and `AGENTS.md` rely on that path. Test in A2.
4. A Dokploy redeploy (repo re-cloned) keeps the nginx config, and nginx reaches this project's app. Check in D1.
5. With Redis down, a rate-limited endpoint behaves as D3 decides. Test in B2.

---

## Stage A — template generation and docs

### Task A1: Stop shipping `CLAUDE.md` and `CHANGELOG.md` (B6, B5 part 1) — DEC-006, do this first

**Files:**
- Delete: `{{ project_pascal }}/CLAUDE.md.jinja` and `{{ project_pascal }}/CHANGELOG.md`.
- Create: `{{ project_pascal }}/docs/conventions.md`, from `CLAUDE.md.jinja` lines 24–195:
  - "Project Overview" (lines 24–26), written without `{{ project_name }}`, since `docs/` is not rendered.
  - "Architecture" (lines 28–65).
  - "Coding Guidelines" (lines 66–177).
  - "Development Workflow" (lines 178–195), minus the two `CHANGELOG.md` bullets.
- Modify: `{{ project_pascal }}/docs/testing.md`. Merge in the rules from `CLAUDE.md.jinja` "Testing" (lines 196–220) that it does not already state. `auth_client` lives in `app/conftest.py` (B5, `docs/testing.md:27`).
- Modify: `{{ project_pascal }}/README.md.jinja`. Add a "Documentation" section with the index table from `CLAUDE.md.jinja` lines 11–22, plus a row for `docs/conventions.md`.
- Modify: the `copier.yml` comments that cite the shipped `CLAUDE.md` (lines 7–8, 28–30).
- Modify: `AGENTS.md:84`: the reason for the leading `/` cites the shipped `{{ project_pascal }}/CLAUDE.md`, so rewrite it.
- Modify: `AGENTS.md:87`: drop the sentence that keeps the `CHANGELOG.md` seed.
- Modify: `AGENTS.md:270`: point the convention line at `docs/conventions.md`.

- [ ] **Step 1:** Run `make dev`. Expect `/tmp/djast-dev/MyProject/` to have no `CLAUDE.md` or `CHANGELOG.md`.
- [ ] **Step 2:** Run `grep -rn "CLAUDE.md\|CHANGELOG" /tmp/djast-dev/MyProject --exclude-dir=node_modules --exclude-dir=build_output`. Expect no output.
- [ ] **Step 3:** Run `grep -rn "auth/tests/conftest" '{{ project_pascal }}'`. Expect no output.
- [ ] **Step 4:** Check that every link in the generated `README.md` resolves to a file.
- [ ] **Step 5:** Commit.

### Task A2: Copier output fixes (B1, B2) — checked

B2 cause: `copier.yml` sets `_exclude`, which replaces Copier's defaults (those include `.git`). The entry `.git/` has a trailing slash, so it excludes the folder's contents but not the folder itself. That is the same mechanism DEC-002 recorded for `/proto/`. A generate today left exactly one empty folder: `.git`.

**Files:** Modify `copier.yml`:
- `.git/` → `.git`; same for `.claude/` and `.specs/` (same class).
- The `project_pascal` default (line 54) becomes the expression below (D6). The `title` filter lowercases inner capitals: a generate today with a CamelCase name gave a folder whose inner capital was lowercased (for example `Gamehub/` for "GameHub").

```jinja
{% for w in project_name.replace('-', ' ').replace('_', ' ').split() %}{{ w[0] | upper }}{{ w[1:] }}{% endfor %}
```

- [ ] **Step 1:** Generate with `-d project_name="MyAPI tool"` into the scratchpad. Expect `MyAPITool/`.
- [ ] **Step 2:** Generate with `-d project_name="my-blog_app"`. Expect `MyBlogApp/`.
- [ ] **Step 3:** Run `make dev`. Expect `MyProject/`.
- [ ] **Step 4:** Run `find <dest> -type d -empty -not -path '*/node_modules/*'`. Expect no output.
- [ ] **Step 5:** Commit.

### Task A3: Environment files (Q1, Q2, G28) — checked

- Q2 cause: `_generate_secrets.py` replaces `DB_PASSWORD="GENERATE_ME"` everywhere it appears. That includes the commented line `dev.env.jinja:23`, so the real password lands in a comment too (confirmed by a generate).
- Q1: the generated `.gitignore` ignores `prod.env` (line 263) but not `dev.env`.
- G28: `prod.env.example.jinja` has no `AUTH_USER_MODEL_TYPE`, so production falls back to `"django"` while dev uses the answer given at generate time.

**Files:**
- Modify `{{ project_pascal }}/_generate_secrets.py`: anchor all three patterns to the start of a line (`re.MULTILINE`, `^KEY=`). Before it fills anything, write the unfilled text to `dev.env.example` (D5).
- Modify `{{ project_pascal }}/.gitignore`: add `dev.env` next to `prod.env`.
- Modify `{{ project_pascal }}/prod.env.example.jinja`: add `AUTH_USER_MODEL_TYPE="{{ auth_user_model }}"`.
- Modify `{{ project_pascal }}/README.md.jinja`, "Quick Start": a teammate runs `cp dev.env.example dev.env` and replaces each `GENERATE_ME`.

- [ ] **Step 1:** Generate with `-d auth_user_model=email`. Expect `grep -c '^[^#].*GENERATE_ME' dev.env` to give `0` (no uncommented placeholder left), and line 23 of `dev.env` to still read `# DB_PASSWORD="GENERATE_ME"`.
- [ ] **Step 2:** Expect `dev.env.example` to hold `GENERATE_ME` placeholders and no generated value.
- [ ] **Step 3:** Run `git init && git check-ignore dev.env` in the generated folder. Expect `dev.env`.
- [ ] **Step 4:** Expect `prod.env.example` to contain `AUTH_USER_MODEL_TYPE="email"`.
- [ ] **Step 5:** Start the app with an unfilled copy of `dev.env.example`. Expect it to refuse with the template-secret message.
- [ ] **Step 6:** Commit.

### Task A4: Documentation fixes (B7, G24, G13, G30)

**Files:**
- `{{ project_pascal }}/quickstart.md:9-13` (B7, checked): step 1 becomes `copier copy --trust gh:AGTGreg/Djast <dest>`, then `cd <dest>/<ProjectFolder>` and `docker compose up --build`. Today it says `git clone`.
- `{{ project_pascal }}/docs/admin.md:88` (G24, checked, D4): the route is `PUT /admin/{app}/{model}/{pk}/`, and it takes the full record.
- `{{ project_pascal }}/docs/production-deployment.md` → "Volumes" (G13, as reported). A new volume mounted by `app`, the worker and the scheduler can fail on the first `up` (`mkdir …: file exists`). Fix it with `depends_on`, or run `up` again.
- `{{ project_pascal }}/docs/production-deployment.md` → "Nginx" (G30, as reported). The admin sends `Authorization: Bearer`, so HTTP basic auth in front of the site blocks it. Exempt `/admin`, `/api/v1/admin/` and the auth endpoints the admin calls (`refresh`, `logout`, `users/me`, `change-password`).

- [ ] **Step 1:** Run `grep -n "git clone" '{{ project_pascal }}/quickstart.md'`. Expect no output.
- [ ] **Step 2:** Run `grep -n "PATCH" '{{ project_pascal }}/docs/admin.md'`. Expect no output, unless D4 chose a real PATCH.
- [ ] **Step 3:** Commit.

### Task A5: Transaction timing (G16, G14) — as reported, depends on D2

`requirements.txt` gives only ranges: `fastapi[standard]>=0.135.1,<0.150.0` and `sqlalchemy[asyncio]>=2.0.0,<3.0.0`. Both findings depend on the installed versions.

- [ ] **Step 1:** In a fresh `docker compose build --no-cache`, run `pip show fastapi sqlalchemy starlette` and write the versions in the commit body.
- [ ] **Step 2 (G16):** Write a failing test. A write endpoint's row must be visible to a second session as soon as the response arrives.
- [ ] **Step 3 (G16):** Apply D2. `docs/models.md:161` currently says the dependency "commits on success" with no word on timing, so it needs updating either way.
- [ ] **Step 4 (G14):** Probe it. With the installed SQLAlchemy, do `after_commit` and `after_rollback` fire when a savepoint ends? `get_or_create` and `update_or_create` use savepoints (`docs/models.md:117`). If they fire, document it there, with `session.in_nested_transaction()` as the way to tell the cases apart. If they do not fire, record that in the worklog and drop G14.
- [ ] **Step 5:** Run the full suite in both modes on Postgres, then commit.

## Stage B — settings defaults

### Task B1: SQL echo and logged parameters (G19, G26) — checked

- G19: `app/djast/database.py:11` builds the engine with `echo=settings.DEBUG`, so dev prints every SQL statement and its parameters to stdout.
- G26: `build_engine` (`app/djast/db/engine.py:67-80`) never sets `hide_parameters`, so a failed statement's exception text carries its bound values into logs.

**Files:**
- Modify `app/djast/settings.py.jinja`: `DB_ECHO: bool = False`.
- Modify `app/djast/db/engine.py`: `build_engine(db_config: dict[str, Any], echo: bool = False, hide_parameters: bool = True) -> AsyncEngine`.
- Modify `app/djast/database.py:11`: `build_engine(..., echo=settings.DB_ECHO, hide_parameters=not settings.DEBUG)`.
- Modify `docs/models.md` (database config): document `DB_ECHO`.
- Test: create `app/djast/tests/test_database.py`.

- [ ] **Step 1:** Write `test_build_engine_hides_parameters_by_default`: `build_engine(<sqlite cfg>).sync_engine.hide_parameters is True`.
- [ ] **Step 2:** Write `test_db_echo_defaults_off`: `Settings().DB_ECHO is False`.
- [ ] **Step 3:** Run both and confirm they fail. Implement. Run them again and confirm they pass.
- [ ] **Step 4:** Run the full suite in both modes, then commit.

### Task B2: Rate limits when Redis is down (G17) — as reported, depends on D3

`app/djast/rate_limit.py:6-10` builds `Limiter` without `swallow_errors`.

**Files:**
- Modify `app/djast/settings.py.jinja`: `RATE_LIMIT_FAIL_OPEN: bool = True`.
- Modify `app/djast/rate_limit.py`: pass `swallow_errors=settings.RATE_LIMIT_FAIL_OPEN`.
- Modify the rate limiting section of `docs/security.md`.

- [ ] **Step 1:** Write a failing test. With the limiter's storage pointed at an unreachable Redis, a rate-limited endpoint does not return 500 when the setting is on.
- [ ] **Step 2:** Implement, then run the test and the full suite.
- [ ] **Step 3:** Commit.

## Stage C — port the ready patches (P1–P7)

Source: `P1.patch`–`P6.patch` in the downstream repo's port folder (path via the OpenViking file above). Apply each from this repo's root with `git apply -3 -p3 --directory='{{ project_pascal }}' <folder>/<P>.patch`. The patches contain only generic Djast code: no project names in their bodies (checked).

Rebuild the admin after each frontend patch with `npm ci && npm run build` in `app/admin/frontend`, then commit `build_output/`. Node runs on the host (v24.11.0). No doc in this repo says where; the owner did not choose, and `npm ci` from the lockfile keeps the build independent of that choice. Name the Node version in each build commit.

### Task C1: Reproducible admin build (P4 → B10) — first in Stage C, so later builds compare cleanly

- [ ] **Step 1:** Apply P4. It adds `@source not "../build_output"` to `src/index.css`.
- [ ] **Step 2:** Build twice. Expect the file names in `build_output/` to be the same both times.
- [ ] **Step 3:** Commit.

### Task C2: Save errors visible on the form (P2 → B11)

- [ ] **Step 1:** Apply P2 (`DetailScreen.tsx`), then rebuild.
- [ ] **Step 2:** In the browser, a model validation error inside a nested field shows under that field, with the rest of its path as a prefix. An error that names no field shows in the form-level box.
- [ ] **Step 3:** Commit.

### Task C3: JSON field type and editor (P1 + P3 → G1)

- [ ] **Step 1:** Apply P1, then P3 (P3 builds on P2's `DetailScreen.tsx`). Rebuild.
- [ ] **Step 2:** Close the two known limits from the source's final review:
  - `ColumnMeta.is_json` must also detect a `TypeDecorator` whose `impl` is `JSON`. Add `test_field_type_json_typedecorator` to `admin/tests/test_registry.py`.
  - Document in `docs/admin.md` → "Field types" that a JSON round trip through the browser turns `1.0` into `1` and loses integers above 2^53.
- [ ] **Step 3:** Run the tests the patches add (`admin/tests/test_registry.py::test_field_type_json`, `admin/tests/test_json_fields.py`) and the full suite.
- [ ] **Step 4:** Browser check on a model with a JSON column (add a throwaway one if none exists):
  - the editor shows, with colours;
  - broken JSON gets a red mark, and the save is blocked with "Not valid JSON";
  - a valid edit saves;
  - the list shows compact JSON;
  - the editor chunk loads only on the detail screen.
- [ ] **Step 5:** Commit.

### Task C4: Admin writes never return 500 (P5 → B9, B12), then the renamed 422 constant (B4)

- [ ] **Step 1:** Apply P5 (`admin/views.py` and 5 tests in `admin/tests/test_views.py`). Run those tests.
- [ ] **Step 2 (B4, checked):** Rename `status.HTTP_422_UNPROCESSABLE_ENTITY` to `status.HTTP_422_UNPROCESSABLE_CONTENT`. Today the only site is `admin/views.py:68`; grep again after P5. First confirm the installed Starlette has the new name (see the A5 step 1 versions).
- [ ] **Step 3:** Run the full suite. Expect no `HTTP_422_UNPROCESSABLE_ENTITY` deprecation warning.
- [ ] **Step 4:** Commit.

### Task C5: API docs switch (P6 → G10)

- [ ] **Step 1:** Apply P6. It adds `API_DOCS_ENABLED`, default off, in `settings.py.jinja` and `main.py`, plus `djast/tests/test_api_docs.py`.
- [ ] **Step 2:** Run the new tests and the full suite.
- [ ] **Step 3:** Document the setting in `docs/production-deployment.md` → "Environment Reference". `quickstart.md:15` says "Docs at `/docs`", so add that dev needs `API_DOCS_ENABLED=1` (and set it in `dev.env.jinja`).
- [ ] **Step 4:** Commit.

### Task C6: Smoke test list (P7 → G6) — checked

- [ ] **Step 1:** Copy the source's `app/smoke_tests.txt` to `{{ project_pascal }}/app/smoke_tests.txt`. All 18 test ids exist in today's suite.
- [ ] **Step 2:** Add the inner-loop command to `docs/testing.md`: `python -m pytest -q $(grep -v "^#" smoke_tests.txt) <app>/tests`. The full suite still runs before a release.
- [ ] **Step 3:** Run the command once in each mode, then commit.

## Stage D — Dokploy compose file

### Task D1: Make `docker-compose.dokploy.yml` work as shipped (G27, G29) — checked against the file, deploy not yet tried

- G27: every service reads `env_file: prod.env` (lines 37–38, 80–81, 106–107, 132–133), but Dokploy writes its Environment tab to `.env`.
- Also G27: nginx bind-mounts `./nginx/nginx.dokploy.conf` (line 156). A redeploy re-clones the repo, which can leave that mount empty.
- G29: there is no network setup for Dokploy's Traefik, and nginx's upstream is the plain name `app` on a network shared with other projects.

**Files:**
- Modify `docker-compose.dokploy.yml`:
  - `env_file: .env` in all four services;
  - the header step 3 (line 25) says to paste the values into Dokploy's Environment tab;
  - nginx: replace `image:` and the conf mount with `build: {context: ./nginx, dockerfile: Dockerfile.dokploy}`;
  - nginx joins `default` and `dokploy-network` (`external: true`), with label `traefik.docker.network=dokploy-network`;
  - the app gets a network alias that is unique per project.
- Create `nginx/Dockerfile.dokploy`: `FROM nginx:1.27-alpine`, remove the default conf, `COPY nginx.dokploy.conf /etc/nginx/conf.d/default.conf`.
- Modify `nginx/nginx.dokploy.conf:7`: the upstream uses the alias.
- The alias needs the project slug, so rename both files to `.jinja` and use `{{ project_slug | replace('_', '-') }}-app`. Neither file contains Jinja markers (`{{`, `{%`, `{#`) today (checked).

- [ ] **Step 1:** Generate, then run `docker compose -f docker-compose.dokploy.yml config` with a dummy `.env`. Expect it to parse, with the alias present in both files.
- [ ] **Step 2:** Run `docker compose -f docker-compose.dokploy.yml build nginx`. Expect the config inside the image.
- [ ] **Step 3:** Owner: a real Dokploy deploy before the release tag. **Open until done.**
- [ ] **Step 4:** Commit.

## Stage E — needs a design first (no tasks yet)

One row per item. Each one gets its own design note and plan before any code, and all are **as reported**.

| Id | Question | Proposed direction |
|---|---|---|
| B8 | `makemigrations` writes an Enum column's CHECK twice, so the first migration fails with `create_constraint=True`. | A render hook in `migrations/env.py` that drops the duplicate, plus a test with an Enum column. |
| G7 | Enum columns need three manual flags. | A `models.EnumColumn(MyEnum)` helper with safe defaults. Solve together with B8. |
| G2 | The admin has no relation picker, inline child rows or filter by parent. | Scope a relation picker first. Largest item. |
| G3 | The admin has no async save hook for checks that need the database. | `async def validate(self, session, obj)` on `ModelAdmin`, or document the session-event pattern. |
| G21 | The admin has no custom row actions and no read-only fields. | A declarative `actions` list and `readonly_fields` on `ModelAdmin`. |
| G11 | Admin frontend upkeep: 13 `npm audit` findings, 18 lint errors, no frontend test runner. | Update the packages and fix the lint errors after Stage C, then add Vitest. |
| G4 | The scheduler is cron-only. | taskiq's Redis schedule source for one-off times. |
| G5 | Tests default to SQLite while dev and prod run Postgres. | Default to the compose Postgres when it is reachable. |
| G9 | Asking for `(db_session, schema)` in that order can hang teardown. | Make `db_session` depend on `schema` and roll back in its own teardown. Add a pytest timeout. |
| G12 | `auth_client` shares one session across requests, so a refused request undoes earlier ones. | A session per request over a test transaction. |
| G23 | Tests use the real broker, so `.kiq()` from a view reaches the dev worker. | An autouse fixture in `app/conftest.py` that resets to the in-memory broker. |
| G8 | Apps cannot ship their own `manage.py` commands. | Also discover `<app>/commands/*.py`. |
| G20 | Commands get raw `*args` and lose their traceback. | An optional `argparse` parser per command. Re-raise when `DEBUG` is on. |
| G15 | There is no shared Redis client or reusable lockout helper. | `djast.redis` for the client, and a `djast.utils.lockout` helper. |
| G18 | No documented way to serve a single-page app at the site root. | An `exclude` list on `SPAStaticFiles`, an explicit hook order, and a docs section for the root case. |
| G22, G25 | The email backend cannot send proper transactional mail (display name, multipart text part, raising on failure, inline images, queued vs sent). | A stdlib `email` and `smtplib` backend. |

## Dropped or out of scope

- **B3** (push and tag releases): dropped, owner's decision 2026-12-03. It was already resolved by `v0.1.0`.
- **The port guide's "update `CHANGELOG.md`" step:** void under DEC-003.
- **Security reports:** tracked privately, outside this public repo.
- **Project-specific code** in the source repo: not ported. The source's port guide lists it.

## Goal check

- A1 changes what a generated project contains: it no longer has an agent rules file (DEC-006).
- C5 turns the API docs off by default, so a new project no longer shows `/docs` unless `API_DOCS_ENABLED` is set. The quickstart promises `/docs`; C5 step 3 covers that.
- D2's recommended option changes when Djast's own endpoints commit.
- No other item changes what Djast promises.
