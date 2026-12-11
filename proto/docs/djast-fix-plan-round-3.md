# Djast fix plan — round 3 (v0.2.0)

**Date:** 2026-12-12 · **Status:** draft, awaiting the owner's approval. No task starts before it.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land the fixes a framework-wide audit verified, so `v0.2.0` ships a leaner, sturdier framework with the same quick start.

**Architecture:** Three stages. Stage 1 (13 PRs, full tasks below) lays the dev, test and CI ground and heads the chains of PRs that share files. Stage 2 (31 PRs, one line each here; each gets full tasks when stage 1 has merged) holds the remaining fixes. Stage 3 is tracked outside this repo. `v0.2.0` is tagged right after stage 3 merges.

**Tech Stack:** Copier, FastAPI, SQLAlchemy 2 async, Alembic, slowapi, redis-py, taskiq 0.12.1, Granian, nginx, Docker Compose, React admin (Vite).

**Spec:** the audit's verified report and the reviewed fix designs, kept in the owner's private audit folder. Each task below carries the decisions the implementer needs; the report is not needed to execute it.

## Decisions

**Decided (owner):**
- Every task in this plan ships in `v0.2.0`, in this order (2026-12-12, DEC-022).
- OAuth callback refusals redirect to the frontend with an error code instead of answering JSON (2026-12-11; Task 1.9, replaces the 400 answers of DEC-017 and DEC-020).
- A view may commit just before `.kiq()` when the task reads what the view wrote: a documented exception to DEC-010 (2026-12-11; Task 2.17).
- A setting is added only where two real deployments differ, and some defaults stay development-friendly: Djast is a framework, not an app (2026-12-11).

**Assumptions to confirm (the owner's answers to the report's questions 6 and 7 carried no recommendation, so the plan states one):**
- A1: Tasks 1.3 (repo CI), 1.4 (the suite's own Redis database) and 1.5 (SQLite foreign keys and savepoints) are fixes, not docs-only or skipped. Effort S, S, M. — confirm?
- A2: The low-rated items join this round as fixes: Tasks 1.6, 2.4, 2.9 (its test-file half), 2.10, 2.26, 2.27 (its image half), 2.29, 2.30. — confirm?
- A3: The real Dokploy deploy (Milestone, Stage D) runs from `master` after stage 2 merges, so it includes the deploy changes of Tasks 1.12, 1.13, 2.13, 2.18, 2.24, 2.26, 2.27, 2.28 and 2.31. — confirm?

## Global Constraints

- Edit `template/`, never the generated copy. Test instance: `make dev` (writes `/tmp/djast-dev/MyProject`), then `cd /tmp/djast-dev/MyProject && docker compose up -d --build`.
- Tests run in the app container, in both auth modes:
  `docker compose exec app python -m pytest <path>` and `docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest <path>`. A task marked **Postgres** also runs the Postgres suite (`docs/testing.md`, corrected by Task 1.2).
- Every task ends with: the full suite green in both modes; one commit for the fix; one commit adding its `proto/WORKLOG.md` entry that names the fix's real short hash; the PR.
- **Branches:** one branch and one PR per task. Each branch stacks on the previous task's branch, in this plan's order, and its PR targets that branch (as in round 2). PRs merge bottom-up with merge commits. Never squash, and never rebase a branch whose worklog entry names a hash. A rejected PR in the middle is reverted by a new commit on top, not rebased out.
- **DEC entries:** a task that records a decision adds it to `proto/decisions.md` in its own PR, as its last commit, numbered at commit time (`grep -h "^## DEC-" proto/decisions.md | sort -V | tail -1`, plus one). The stack keeps numbers unique. `sh proto/bin/check` passes before every commit that touches `proto/`.
- **Public wording:** a PR, commit message, test name, docs text or DEC entry describes its own change and behaviour only. A weakness you notice elsewhere goes to the owner privately, never into the repo.
- Do not move the pins `taskiq==0.12.1`, `taskiq-redis<1.2.4`, `redis<8`.
- Known traps: a write followed by a raise is rolled back (`get_async_session`); tests of a write that must survive an error use `real_session_client` (`template/app/auth/tests/test_views.py`). httpx test cookies with base URL `https://test` need `domain="test.local"`.
- Projects generated from `v0.1.0` have no `.copier-answers.yml` (DEC-016), so they port changes by hand. Each task's **Existing projects** line says what to port.
- Settings added by this plan: `DB_POOL_SIZE`, `DB_MAX_OVERFLOW` (Task 2.28), `GRANIAN_WORKERS` (Task 2.26, an image `ENV`, not a settings field). `TEST_REDIS_URL` is test-only and documented in `docs/testing.md` only, like `TEST_DATABASE_URL`. No Redis timeout setting (Task 1.11).

## Review Focus

1. A fresh machine or CI runner with no `/tmp/djast-dev` runs `make dev` cleanly, and a second `make clean` exits 0. Checked in Task 1.1.
2. A Redis URL with credentials, `rediss://`, a query string or `?db=` keeps everything but the database number when the suite moves to DB 15. Test in Task 1.4.
3. Cancelling at the provider during a **link** returns to the link page, not the login page, and leaves no linked account. Test in Task 1.9.
4. A user who already put `?socket_timeout=` in a Redis URL keeps their value over the new code default. Test in Task 1.11.
5. A deploy with no committed migrations, or a failing one, stops before the app starts, and `logs migrate` says why. Checked in Task 1.13.

---

## Stage 1 — ground and chain heads

### Task 1.1: `make dev` removes the previous instance's volumes

**Files:** Modify `Makefile`, `AGENTS.md` (the `make dev` line in "Working on the code", outside the proto markers), `docs/quickstart.md` (step 1), `README.md` (dev section), `template/README.md.jinja` (after the fresh-clone `dev.env` block).

- [ ] **Step 1: Reproduce.** `make dev`, `cd /tmp/djast-dev/MyProject && docker compose up -d db`, `make dev` again: `docker volume inspect myproject_db_data` still exists, and `up --build` then `makemigrations` fails with "password authentication failed".
- [ ] **Step 2: Implement.** `dev: clean`. `clean` runs `docker compose -f template/docker-compose.yaml -p myproject down -v --remove-orphans`, then `rm -rf /tmp/djast-dev`. No leading `-`: a failed cleanup stops make. Comment: a regenerated `dev.env` has a new DB password while the old `db_data` volume keeps the old one; never drop `-f`, because the label-based form also removes `myproject_postgres_data` and `myproject_app_volume`.
- [ ] **Step 3: Docs.** AGENTS.md: "the next `make dev` stops it and deletes it with its Docker volumes". The three user docs get: "Reusing a folder name you ran before? Run `docker compose down -v` in it before the first `up`: it deletes that folder's dev database, whose volume keeps the old password."
- [ ] **Step 4: Verify.** Repeat step 1: the volume is gone and `migrate` succeeds. `rm -rf /tmp/djast-dev` with volumes present, then `make dev`: they are removed. `make clean` twice: the second exits 0. `docker volume ls` still lists `myproject_app_volume` and `myproject_postgres_data`. This stops the shared dev instance: run it when no one uses it.

**Existing projects:** none.

### Task 1.2: Postgres test commands and stale testing docs

**Files:** Modify `docs/testing.md`, `template/README.md.jinja`, `docs/taskiq.md`, `docs/conventions.md`.

- [ ] **Step 1: Reproduce.** The documented Postgres command fails with "password authentication failed" (`docs/testing.md`) or "role root does not exist" (`template/README.md.jinja`): the host shell expands `$DB_USER` and friends inside double quotes.
- [ ] **Step 2: Fix the commands** in both files:
  `docker compose exec db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "CREATE DATABASE test_db OWNER $POSTGRES_USER;"'` (once), then
  `docker compose exec app sh -c 'TEST_DATABASE_URL="postgresql+asyncpg://$DB_USER:$DB_PASSWORD@db:5432/test_db" python -m pytest'`.
  Add: single quotes leave the variables to the container; for email mode add `-e AUTH_USER_MODEL_TYPE=email` after `exec`.
- [ ] **Step 3: Fix stale prose.** `testing.md`: `new_user_payload(mode, password=...)`; drop "and uses an in-memory task broker"; the items examples use `/api/v1/myapp/items`. `taskiq.md`: drop "on InMemoryBroker"; replace the `_reset_broker` paragraph and fixture with: tests keep the `TASKIQ_BROKER_URL` broker, so an un-mocked `.kiq()` reaches the running dev worker; call the task function directly or mock `.kiq()` (both examples). `conventions.md`: drop "Tests use InMemoryBroker via _reset_broker()".
- [ ] **Step 4: Verify (Postgres)** in your own scratch generate, not the shared instance: the db command creates `test_db`; the app command is green in both modes.

**Existing projects:** use the corrected commands; their copies of the docs keep the old ones.

### Task 1.3: Repo CI runs the generated suite (assumption A1)

**Depends on:** 1.1, 1.2. **Files:** Create `.github/workflows/tests.yml` (repo root; never shipped, `copier.yml` renders only `template/`). Modify `template/app/conftest.py` (header comment).

- [ ] **Step 1: Write the workflow.** Triggers `pull_request` and `push` to `master`, both with `paths-ignore: proto/**`. `permissions: contents: read`, `runs-on: ubuntu-latest`, `timeout-minutes: 30`. Steps: `actions/checkout` at its latest major tag (check its releases page) with `fetch-depth: 0`; `pipx install copier`; `make dev`; in `/tmp/djast-dev/MyProject`: `docker compose up -d --build`; wait with `until docker compose exec -T db sh -c 'pg_isready -h 127.0.0.1 -U "$POSTGRES_USER"'; do sleep 1; done` and `until docker compose exec -T redis redis-cli ping; do sleep 1; done`; create `test_db` with Task 1.2's command plus `-T`; for mode in `django email`: `docker compose exec -T -e AUTH_USER_MODEL_TYPE=$mode app python -m pytest -q -p no:cacheprovider`, then the same through Task 1.2's Postgres form.
- [ ] **Step 2: conftest comment.** "CI runs it once per mode" becomes "so run it once per mode".
- [ ] **Step 3: Verify.** Green on its own PR. On a throwaway branch with one failing assert, red at the first pytest step. Each mode's Postgres step collects as many tests as its SQLite step. A PR touching only `proto/` does not start it. Do not make it a required check: `paths-ignore` would block proto-only PRs.
- [ ] **Step 4: DEC.** Djast's repository runs the generated project's suite (both auth modes, SQLite and Postgres) in GitHub Actions on every PR and push to `master`; generated projects ship no CI.

**Existing projects:** none.

### Task 1.4: The test suite uses its own Redis database (assumption A1)

**Depends on:** 1.3. **Files:** Modify `template/app/conftest.py`, `docs/testing.md`. Create `template/app/djast/tests/test_suite_isolation.py`.

- [ ] **Step 1: Write the failing tests.**
  - `test_suite_redis_is_not_the_apps`: with `app = Settings()` (a fresh env read): `settings.REDIS_URL == settings.RATE_LIMIT_REDIS_URL`; `settings.REDIS_URL not in {app.REDIS_URL, app.RATE_LIMIT_REDIS_URL}`; the auth client's and the limiter storage's `connection_kwargs['db']` equal the db parsed from `settings.REDIS_URL`.
  - `test_test_redis_url_swaps_only_the_db` (`from conftest import _test_redis_url`, `TEST_REDIS_URL` unset, `app_urls=[]`): `rediss://:pw@cache.example.com:6380/1?ssl_cert_reqs=none` → same with `/15`; `redis://redis:6379` → `redis://redis:6379/15`; `redis://redis:6379?db=1` → `redis://redis:6379/15`; `unix:///run/redis.sock?db=1` raises `RuntimeError`; with `TEST_REDIS_URL=redis://other:6379/0` it returns that.
  - `test_test_redis_url_refuses_an_app_db`: `_test_redis_url('redis://redis:6379/1', ['redis://redis:6379/15', 'memory://'])` raises (the `memory://` entry is skipped); `TEST_REDIS_URL` equal to an app URL raises; app URLs on DB 1 and 2 return the DB 15 URL.
- [ ] **Step 2: Run, expect FAIL** (`ImportError` on `_test_redis_url`; the first test's assertions fail).
- [ ] **Step 3: Implement `_test_redis_url(url: str, app_urls: list[str]) -> str`** in `conftest.py`: `TEST_REDIS_URL` if set; else rebuild with `urllib.parse` keeping scheme, credentials, host, port and query, path `/15`, dropping any `db` query key. A scheme other than `redis`/`rediss` raises `RuntimeError` naming `TEST_REDIS_URL`; so does a result whose (host, port, db), read with `redis.connection.parse_url`, matches a redis app URL. Import `settings` above `import main` and set `settings.REDIS_URL = settings.RATE_LIMIT_REDIS_URL = _test_redis_url(...)` first, because the auth and limiter clients bind at import. `redis_cleanup` flushes that one URL. Leave the task broker alone.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `testing.md`: the suite uses Redis DB 15 of `REDIS_URL` so it never deletes the app's data; set `TEST_REDIS_URL` for a Redis that allows only DB 0, a unix socket, or one whose DB 15 is in use.

**Existing projects:** port `conftest.py`.

### Task 1.5: SQLite enforces foreign keys and real savepoints (assumption A1)

**Depends on:** 1.2, 1.4. **Postgres.** **Files:** Modify `template/app/djast/db/engine.py`, `template/app/djast/database.py`, `template/app/conftest.py`, `template/app/admin/tests/test_views.py`, `docs/models.md`, `docs/testing.md`, `template/README.md.jinja`. Create `template/app/djast/tests/test_sqlite.py`.

- [ ] **Step 1: Write the failing tests** in `test_sqlite.py`, on tmp-file SQLite engines:
  - `test_sqlite_refuses_an_orphan_row_and_cascades_a_delete`: with `prepare_sqlite(build_engine({'ENGINE': 'sqlite', 'NAME': ...}))`, tables `parent` and `child(pid REFERENCES parent ON DELETE CASCADE)`: inserting a child with pid 99 raises `IntegrityError` with `orig.sqlite_errorname == 'SQLITE_CONSTRAINT_FOREIGNKEY'`; deleting a parent leaves 0 children.
  - `test_migrations_engine_keeps_foreign_keys_off`: a bare `build_engine` reads `PRAGMA foreign_keys == 0` (guard: passes before and after).
  - `test_the_app_engine_enforces_foreign_keys_on_sqlite`: a subprocess with `DB_ENGINE=sqlite`, `DB_NAME=<tmp>` imports `djast.database.engine` and prints `PRAGMA foreign_keys`: returncode 0, stdout `1`.
  - `test_sqlite_rolls_back_a_savepoint_that_opened_the_transaction`: SELECT, then `begin_nested` INSERT 1, then rollback: a fresh session counts 0. INSERT 5, nested INSERT 6, rollback: no error, count 0.
  - In `admin/tests/test_views.py`, remove the SQLite skip (and the unused `db_session` parameter) from `test_create_pointing_at_a_missing_record_returns_400`: it expects 400 and "A record this one refers to does not exist.".
- [ ] **Step 2: Run, expect FAIL** (`prepare_sqlite` missing; the admin test gets 201).
- [ ] **Step 3: Implement `prepare_sqlite(engine: AsyncEngine) -> AsyncEngine`** in `engine.py`: unchanged unless `engine.dialect.name == 'sqlite'`; else register on `engine.sync_engine` a `connect` listener running `PRAGMA foreign_keys=ON` through a cursor, and a `savepoint` listener: `if not conn.connection.driver_connection.in_transaction: conn.exec_driver_sql("BEGIN")`. Docstring: migrations run without it. Call it in `djast/database.py` (`engine = prepare_sqlite(build_engine(...))`) and in `conftest.py` around the test engine. Never in `build_engine`: Alembic's env uses it, and a batch rebuild with foreign keys on cascade-deletes child rows.
- [ ] **Step 4: Run, expect PASS**; full suite both modes (an app test inserting an orphan row is the expected fallout: create the parent first); Postgres suite (the helper is a no-op there).
- [ ] **Step 5: Docs.** `models.md`: a SQLite paragraph (foreign keys and `ON DELETE CASCADE` are enforced, as on PostgreSQL; migrations run with them off), and at the timezone section: SQLite returns timezone-aware columns naive; attach the zone with `value.replace(tzinfo=ZoneInfo(settings.TIME_ZONE))` before comparing with `djast.utils.timezone.now()`. `testing.md` and `template/README.md.jinja`: drop "foreign-key ordering" from what SQLite cannot show.
- [ ] **Step 6: DEC.** The SQLite app and test engines enforce foreign keys and keep savepoints inside the transaction; migrations run with foreign keys off.

**Existing projects:** port `engine.py`, `database.py`, `conftest.py`. `PRAGMA foreign_key_check` lists orphan rows already in a SQLite dev database.

### Task 1.6: Auth regression tests (assumption A2)

**Files:** Modify `template/app/auth/tests/test_views.py`, `template/app/auth/tests/test_verification.py`, `template/app/djast/tests/test_session_dependency.py`. No runtime change.

- [ ] **Step 1: Add the tests** (each beside its neighbour):
  - `test_refresh_token_rejected_as_bearer`: GET `/users/me` with `Bearer <refresh token>` → 401 "Invalid credentials.".
  - `test_expired_access_token_returns_401`: token `encode_token(user_id, 'access', jti=str(ULID()), exp=now-60, iat=now-120)[1]` → 401 "Invalid credentials.".
  - `test_change_password_revokes_old_access_and_refresh_tokens`: inside `_patch_time_ahead(2)`, change-password → 200; the old access token on `/users/me` → 401; POST `/refresh` with the old cookie → 401.
  - `test_successful_login_resets_failed_login_count`: with `ACCOUNT_LOGIN_MAX_ATTEMPTS=2`: wrong 401, right 200, wrong 401, wrong 401.
  - Rewrite `test_resend_verification_cooldown` to run the real cooldown, patching only `djast.utils.email.send_template_email`: first resend 200, second 429 with "wait" in the detail, `await_count == 1`.
  - `test_a_write_followed_by_a_raise_is_rolled_back` (`_file_db`): an endpoint inserts then raises `HTTPException(400)`; a second session counts 0 rows.
- [ ] **Step 2: Prove each test bites.** Apply each mutation once, see the test fail, revert: delete the token-type check in `validate_access_token` (`auth_backend.py:438-439`); delete the logout-all-devices call after change-password; delete `_clear_failed_logins` on success; make `check_email_cooldown` a no-op; move the session commit into `finally`.
- [ ] **Step 3: Run, expect PASS** in both modes.

**Existing projects:** none.

### Task 1.7: `makemigrations` prompts and the rename rewrite

**Files:** Modify `template/app/djast/commands/makemigrations.py`, `template/app/djast/tests/test_makemigrations.py`, `docs/conventions.md`.

- [ ] **Step 1: Write the failing tests** with a shared fixture `mm_project` (tmp `alembic.ini`, `migrations/versions/`, `ROOT_DIR` patched, a fake `command.revision` that writes `0001_auto.py` from given bodies and returns `SimpleNamespace(path=...)`):
  - `test_unanswered_drop_prompt_deletes_migration_and_exits_nonzero`, parametrized over `input` raising `EOFError()` and `RuntimeError('lost sys.stdin')`: `SystemExit` with a truthy code; no `.py` left in `versions/`.
  - `test_unanswered_rename_prompt_deletes_migration`; `test_interrupt_during_review_deletes_migration` (`KeyboardInterrupt` re-raised, file gone).
  - `test_revision_without_script_touches_no_file`, parametrized over `[]` and `None`: returns normally, `input` never called, an older migration untouched.
  - `test_answer_n_deletes_destructive_migration_and_exits_zero`; `test_additive_migration_needs_no_answer`; `test_answer_y_keeps_destructive_migration`.
  - `test_table_rename_rewrite_compiles` (plain and batch; a `comment='prénom'` column): `compile()` succeeds; contains `op.rename_table('shop_item', 'shop_product')` and the reverse; no `create_table`/`drop_table`.
  - `test_column_rename_rewrite_with_non_ascii_compiles` (plain and `batch_op`; a non-ASCII docstring): `compile()` succeeds; the `alter_column` rename both ways; the `drop_index` line intact.
- [ ] **Step 2: Run, expect FAIL** (escaping `EOFError`; `IndentationError`).
- [ ] **Step 3: Implement.** `_ask(question: str) -> bool` returns `input(question).strip().lower() == 'y'`; on `EOFError`/`RuntimeError` it raises `SystemExit('makemigrations needs an answer but stdin has no input; the new migration was deleted. Run it in a terminal, or pipe the answers in.')`. Use it for all three prompts. In `run()`: `script = command.revision(...)`, last item of a list, `None` → print "No migration file was written." and return; `latest_file = Path(script.path)` replaces the newest-mtime glob; wrap the review in `try/except BaseException`: unlink, print "Deleted <name>: makemigrations did not finish.", re-raise. The table-rename branch emits `op.rename_table(...)` exactly like the column branch (no extra indent, no trailing newline). `_get_node_range` converts ast byte columns to character columns per line: `len(line.encode()[:col].decode())`.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Manual (Postgres).** Scratch generate: drop a column, `docker compose exec -T app python manage.py makemigrations </dev/null` exits 1 and leaves no file. Rename a model: makemigrations (y), `migrate`, `downgrade -1`, on SQLite and Postgres.
- [ ] **Step 6: Docs.** `conventions.md`: `printf 'y\n' | docker compose exec -T app python manage.py makemigrations` for scripted runs.

**Existing projects:** port `makemigrations.py`; fix or regenerate any migration an earlier table-rename rewrite produced.

### Task 1.8: Admin uses attribute names; refuses composite primary keys

**Files:** Modify `template/app/djast/db/models.py` (`columns_meta`), `template/app/admin/utils/registry.py` (`_get_pk_names`, `_register_entry`), `template/app/admin/tests/test_registry.py`, `docs/admin.md`. Create `template/app/admin/tests/test_renamed_columns.py`.

- [ ] **Step 1: Write the failing tests.** Test models `_TestRenamed` (`kind: Mapped[str] = mapped_column('type', String(20))`), `_TestRenamedPk` (`id` mapped to `item_id`), `_TestCompositePk` (adds `group_id` to the key).
  - `test_a_renamed_column_is_named_by_its_attribute`: field names `{'id', 'kind'}`; `get_schema().model_validate(_TestRenamed(id=1, kind='a')).kind == 'a'`.
  - `test_a_renamed_primary_key_is_named_by_its_attribute`: `pk_field_names == ('id',)`.
  - `test_exclude_matches_a_renamed_column_by_either_name` (`{'type'}` and `{'kind'}`).
  - `test_create_update_search_and_order_a_renamed_column`; `test_a_renamed_primary_key_finds_its_record`.
  - `test_register_model_with_composite_primary_key_raises`: `ValueError` matching "composite primary key"; the model is not registered.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** `columns_meta` iterates `mapper.columns.items()`, skips when `key in exclude or column.name in exclude`, sets `name=key`. `_get_pk_names` returns `tuple(mapper.get_property_by_column(c).key for c in mapper.primary_key)`. `_register_entry` raises `ValueError(f"{name} has a composite primary key ({...}); the admin supports a single primary-key column only.")`.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `admin.md`: "Defaults to the primary key column"; "The admin needs a single-column primary key; registering a model with a composite key raises ValueError at startup."

**Existing projects:** name renamed columns by their attribute in `field_options`, `list_display`, `search_fields`; remove any composite-key admin registration.

### Task 1.9: OAuth callback refusals redirect with an error code

**Files:** Modify `template/app/auth/exceptions.py`, `template/app/auth/utils/oauth.py`, `template/app/auth/views.py` (callback), `template/app/auth/tests/test_oauth.py`, `docs/auth.md`, `docs/security.md`, `proto/decisions.md`.

- [ ] **Step 1: Write the failing tests.**
  - `test_cancel_at_the_provider_returns_to_the_frontend[google|github]`: callback with `error=access_denied` and a valid state → 302 to `{OAUTH_LOGIN_REDIRECT_URL}?error=access_denied&provider={p}`; replaying the state with `code=x` → `error=invalid_state`.
  - `test_cancelling_a_link_returns_to_the_link_page`: → `{OAUTH_LINK_REDIRECT_URL}?error=access_denied&provider=google`; no `OAuthAccount`.
  - `test_provider_error_text_never_reaches_the_redirect`: `error='server_error<script>'` → location ends `?error=oauth_failed&provider=google`; `<script>` in neither the location nor `caplog.text`.
  - `test_callback_without_state_or_code_returns_invalid_state`: no query → 302 with `error=invalid_state`.
  - Convert the 14 existing callback-refusal tests to a helper `_assert_refused(resp, error, provider='google', link=False)` asserting 302 and the location; keep their row-count assertions.
- [ ] **Step 2: Run, expect FAIL** (422 and JSON 400s).
- [ ] **Step 3: Implement.** `OAuthError.__init__(self, message='', code='oauth_failed')` sets `.code` and `.link = False`. Fixed codes per raise in `oauth.py`: `invalid_state`, `no_verified_email`, `wrong_browser`, `verify_email_first`, `account_inactive`, `identity_linked_elsewhere`, `provider_already_linked`, `account_exists`, `email_not_authoritative`; the rest `oauth_failed`. `handle_callback`: `code` and `state` become `str | None`, new last parameter `error: str | None = None`; `_validate_state(state or '', ...)`; after the browser check, `if error or not code` raise `access_denied` for `error == 'access_denied'`, else `oauth_failed`; log only a known RFC 6749 code; wrap the body in `except OAuthError as exc: exc.link = link_user_id is not None; raise`. The view makes the three query parameters optional and turns an `OAuthError` into `HTTPException(302, headers={'Location': f'{base}?error={e.code}&provider={provider}'})`, `base` being the link or login redirect URL.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `auth.md`: an error-code table (the codes above, plus `access_denied` and `oauth_failed`); the JS snippet reads `?error=` before `?code=`; every "answers 400" in the callback sections becomes the redirect; the two redirect-URL settings rows mention `?error=`. `security.md`: the same where it describes callback refusals.
- [ ] **Step 6: DEC.** OAuth callback refusals redirect to the frontend with `?error=<code>&provider=<name>`; replaces the 400 answers of DEC-017 and DEC-020 (update their Status lines).

**Existing projects:** port the three files; frontend pages at both redirect URLs read `?error=` (and `provider`) before `?code=`.

### Task 1.10: Task retries wait before they run again

**Depends on:** 1.2. **Files:** Modify `template/app/djast/taskiq.py`, `template/app/djast/tests/test_taskiq.py`, `template/app/djast/settings.py.jinja` (retry comments), `docs/taskiq.md`, `docs/conventions.md`.

- [ ] **Step 1: Write the failing tests** (class `TestRetryDelay`):
  - `test_built_broker_waits_before_requeue`: take the retry middleware from `_build_broker().middlewares`; `await mw.on_send(kicker, MagicMock(args=[1], kwargs={'x': 2}), 0.2)` takes at least 0.2 s, awaits `kicker.kiq(1, x=2)` once, never calls `with_labels`.
  - `test_second_attempt_waits_retry_delay`: `InMemoryBroker().with_middlewares(_DelayedRetryMiddleware(default_retry_count=2, default_delay=0.3, use_jitter=False, use_delay_exponent=True, max_delay_exponent=1.0))`; a `retry_on_error=True` task failing once; poll up to 3 s: 2 calls, gap at least 0.3 s.
- [ ] **Step 2: Run, expect FAIL** (no wait; `with_labels(delay=...)` called).
- [ ] **Step 3: Implement `class _DelayedRetryMiddleware(SmartRetryMiddleware)`** with `async def on_send(self, kicker, message, delay)`: `await asyncio.sleep(delay)`, then `await kicker.kiq(*message.args, **message.kwargs)`, no `delay` label. `_build_broker` uses it with the same arguments. Imports at module top.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `taskiq.md`: `TASKIQ_RETRY_MAX_ATTEMPTS` counts all attempts (3 = first run + 2 retries; 1 never retries; 0 removes the middleware); the wait is `RETRY_DELAY` × the retry number, capped at `RETRY_MAX_DELAY`, plus up to 1 s of jitter; only `retry_on_error=True` tasks retry; the wait holds one `--max-async-tasks` slot; a worker killed during the wait drops the retry. `conventions.md` and the settings comments: no "exponential".
- [ ] **Step 6: DEC.** Retry delays wait in the worker, not through a schedule source.

**Existing projects:** port `taskiq.py`.

### Task 1.11: Every framework Redis client times out

**Depends on:** 1.10. **Files:** Modify `template/app/djast/rate_limit.py`, `template/app/auth/utils/auth_backend.py`, `template/app/djast/health.py`, `template/app/djast/taskiq.py`, `template/prod.env.example.jinja`, `template/app/djast/tests/test_health.py`, `template/app/djast/tests/test_rate_limit_fallback.py`, `docs/security.md`, `docs/taskiq.md`. Create `template/app/djast/tests/test_redis_timeouts.py`.

- [ ] **Step 1: Write the failing tests.**
  - `test_limiter_storage_has_socket_timeouts`: `build_limiter(...)._storage.storage.connection_pool.connection_kwargs` has `socket_timeout == 0.5` and `socket_connect_timeout == 0.5`; `test_a_limited_endpoint_with_redis_down` still passes unchanged.
  - `test_auth_redis_client_has_socket_timeouts` and `test_result_backend_has_socket_timeouts`: both kwargs set (1 s).
  - `test_url_query_overrides_code_timeout`: a client built from a URL with `?socket_timeout=2` gets 2.
  - `test_kiq_raises_send_task_error_when_redis_stalls`: an `asyncio.start_server` on `127.0.0.1:0` that never replies; broker URLs point at it; `_KICK_TIMEOUT_SECONDS` patched to 0.2; `pytest.raises(SendTaskError)` around `asyncio.wait_for(noop.kiq(), 3)`, elapsed under 1 s. Teardown: disconnect the broker pool, then close the server.
  - `test_health_ready_redis_check_times_out` (in `test_health.py`): `from_url` called with `socket_timeout=1`, `socket_connect_timeout=1`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** `build_limiter` passes `storage_options={'socket_timeout': 0.5, 'socket_connect_timeout': 0.5}` (the limiter is synchronous and blocks the event loop, so it gets the shortest bound; `ponytail:` comment naming that ceiling). The auth client and the readiness client get `socket_timeout=1, socket_connect_timeout=1`; so does the result backend. The broker pool gets none (the worker's `BRPOP` blocks by design). Add `class _BoundedListQueueBroker(ListQueueBroker)` whose `kick` wraps the parent call in `asyncio.timeout(_KICK_TIMEOUT_SECONDS)`, a module constant `2.0` with a `ponytail:` comment (a fixed bound; a setting only if a deployment needs one); `_build_broker` uses it. No new setting: each client reads its own URL, and URL query parameters win over keyword arguments.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `security.md` (rate-limit fallback): the fallback now also covers a stalled Redis within 0.5 s. `taskiq.md`: `.kiq()` raises `SendTaskError` after 2 s; the task may still be queued; never put `socket_timeout` on `TASKIQ_BROKER_URL`. One comment in `prod.env.example.jinja` after the Redis URLs naming `?socket_timeout=` and `?socket_connect_timeout=`.
- [ ] **Step 6: DEC** (extends DEC-011): Redis clients time out (0.5 s limiter, 1 s auth, readiness and result backend, 2 s enqueue), URL parameters override them, no setting.

**Existing projects:** port the four files; app code that must not fail on an enqueue catches `taskiq.exceptions.SendTaskError`.

### Task 1.12: nginx finds a recreated or scaled app

**Files:** Modify `template/nginx/nginx.conf`, `template/nginx/nginx.dokploy.conf.jinja`, `template/nginx/Dockerfile`, `template/nginx/Dockerfile.dokploy`, `docs/production-deployment.md`.

- [ ] **Step 1: Reproduce** with the scripted check: on a temporary network, container A (alias `app`, returns its hostname on 8000) behind an edge built from the generated `nginx/` (self-signed certs mounted). Five requests return A. Start B with alias `app`, wait 11 s: only A answers.
- [ ] **Step 2: Implement.** Both confs: `resolver 127.0.0.11 valid=10s;` and `upstream app { zone app 64k; server app:8000 resolve; }` (Dokploy: `{{ project_host }}-app:8000 resolve`), with a two-line comment: nginx looks the app up again every 10 s; this conf works only inside Docker. Both Dockerfiles: `FROM nginx:1.30-alpine` (`resolve` needs 1.27.3+; 1.30 is the stable branch).
- [ ] **Step 3: Verify.** Re-run step 1: ten requests reach both A and B. `docker run --rm --network none nginx:1.30-alpine nginx -v` prints 1.30.x; `nginx -t` passes on both rendered confs under `--network none`. A scratch prod stack (own compose project name, never `myproject`): `up -d --build` after an app change → `/health` 200 within 15 s; `--scale app=3` → every replica logs requests. Remove the temporary network by name (never prune).
- [ ] **Step 4: Docs.** `production-deployment.md`: the new image tag; Scaling: "nginx re-reads the app's addresses every 10 seconds, so new replicas get traffic and a recreated app is found again."

**Existing projects:** apply the resolver line, the upstream block and the `FROM` line, then `up -d --build` once.

### Task 1.13: Production compose runs migrations before the app

**Depends on:** 1.12. **Files:** Modify `template/docker-compose.prod.yml`, `template/docker-compose.dokploy.yml.jinja`, `docs/production-deployment.md`, `proto/decisions.md`.

- [ ] **Step 1: Reproduce** on a scratch prod stack (`-p djast-migrate`, first migration made with the dev compose): `select version_num from alembic_version` fails with "relation does not exist".
- [ ] **Step 2: Implement.** A one-shot `migrate` service before `app` in both files: `build: {context: ./app}`, `command: ["python", "manage.py", "migrate"]`, `depends_on: {db: {condition: service_healthy}}`, app's `env_file`, `restart: "no"`, no volumes, a three-line comment. `app`, `taskiq-worker` and `taskiq-scheduler` add `migrate: {condition: service_completed_successfully}`. Never in the dev `docker-compose.yaml` (a fresh project has no `alembic.ini`).
- [ ] **Step 3: Verify.** Success: `up -d --build` exits 0, `migrate` exited 0, app healthy, `alembic_version` holds head. Failure: a migration raising `RuntimeError('probe')` → `up` non-zero, app, worker and scheduler not running, `logs migrate` contains "probe". Re-run: an app change re-runs migrate before app; record what a plain `up -d` does and word the docs by it. `docker compose config -q` passes on both files (with a copied env file).
- [ ] **Step 4: Docs.** `production-deployment.md` step 4: a deploy runs `migrate` before app, worker and scheduler; a failed migration makes `up` exit non-zero with the old app stopped (read `logs migrate`, fix, deploy again); split destructive changes over two deploys; the first deploy needs committed migrations. A service-table row. Rewrite the Dokploy header's manual migrate step. Opt-out: delete the service and its `depends_on` entries.
- [ ] **Step 5: DEC.** The production and Dokploy compose files run `migrate` as a one-shot service that app, worker and scheduler wait on; the dev compose does not.

**Existing projects:** add the service; commit `migrations/` and `alembic.ini` before the next deploy.

---

## Stage 2 — remaining fixes (full tasks follow when stage 1 has merged)

Each row is one branch and PR, stacked in this order. "After" names the tasks whose code or text it builds on.

| # | PR | What it does | After |
|---|---|---|---|
| 2.1 | admin-server-default-editable | A NOT NULL column with both a server default and a plain default stays editable in the admin; only database-filled columns are read-only. | 1.8 |
| 2.2 | admin-enum-options-as-text | Enum columns with int values send their options as text and save the matching member. | 2.1 |
| 2.3 | admin-bulk-delete-through-session | Bulk delete goes through the session, so delete listeners and ORM cascades run. | 2.2 |
| 2.4 | admin-route-auth-tests | A route-table test: every gated admin route answers 401 to anonymous and 403 to non-staff users. Test-only. | 1.5 |
| 2.5 | fix/admin-error-messages | The admin shows the server's error message instead of a blank screen or "[object Object]". | — |
| 2.6 | fix/admin-nullable-fields | An empty field in a nullable column saves NULL; nullable yes/no fields become a —/Yes/No select. DEC. | 2.5, 2.1 |
| 2.7 | fix/admin-keyboard-links | Sidebar, breadcrumb and records are real links; sort headers are buttons with `aria-sort`. | 2.6 |
| 2.8 | orm-constraint-naming-convention | `Base.metadata` names unnamed constraints the way PostgreSQL does. DEC. | 2.1 |
| 2.9 | manager-get-limit-and-manager-tests | `Manager.get()` asks for one row (LIMIT 1) and documents its contract (DEC); the Manager test file is renamed so pytest collects it. | 2.8 |
| 2.10 | feat/get-schema-partial-quickstart | `get_schema(partial=True)` builds a PATCH schema; the quickstart runs every command in the app container. | 2.9, 1.1 |
| 2.11 | fix/makemigrations-model-discovery | One shared helper imports every app's models; an import error stops makemigrations; `models/` packages work. DEC. | 1.7, 2.10 |
| 2.12 | fix/startapp-module-name-conflicts | `startapp` refuses names that would hide an existing Python module. | — |
| 2.13 | fix/gitignore-anchor-directory-patterns | The generated `.gitignore` anchors directory patterns at the project root. | — |
| 2.14 | fix/console-email-full-body | The console email backend prints the whole HTML body. | — |
| 2.15 | fix/smtp-raise-on-failure | Email backends return True or raise, so queued emails retry on SMTP errors. DEC. | 1.10, 2.14 |
| 2.16 | login-commit-before-hash | `authenticate_user` commits after the user lookup, so the pooled connection is returned before the password hash. DEC. | 1.11, 1.6 |
| 2.17 | docs/commit-before-kiq | Docs: a view commits just before `.kiq()` when the task reads what it wrote; one text across `models.md`, `conventions.md` and the README, also naming 2.16's exception. DEC. | 2.16 |
| 2.18 | fix/worker-grace-period | The production worker gets `stop_grace_period: 60s`; the docs state at-most-once delivery. DEC. | 1.13, 2.17 |
| 2.19 | log-auth-failures | Unexpected errors in signup, login and refresh, and failed reset or verification mails, are logged with a traceback and the user id. Leaves `smtp.py` to 2.15. | 1.9, 2.15 |
| 2.20 | csrf-cookie-root-path | The CSRF cookie uses `Path=/`; its docstrings and `conventions.md` follow. | — |
| 2.21 | oauth-links-rate-limit | `GET /auth/oauth/links` is rate limited like `/users/me`, with a row in the rate-limit table. | 1.9 |
| 2.22 | lockout-tradeoff-docs | `security.md` states the trade-off of the published per-username lockout. | — |
| 2.23 | verification-link-survives-login | A login no longer invalidates an email verification link already sent. | 1.6 |
| 2.24 | prod-email-link-urls | `prod.env.example` lists the email link URLs as required; with DEBUG off the app warns at startup while one points at localhost or the placeholder. | 1.13 |
| 2.25 | refresh-token-user-index | Index `RefreshToken.user_id`; drop six unused indexes on the auth tables. | — |
| 2.26 | granian-workers-env | `GRANIAN_WORKERS` (image default 2) sets the worker count. | 1.12, 1.13 |
| 2.27 | app-image-constraints | The app image drops the build toolchain and installs from a shipped `constraints.txt`. DEC. | 2.26, 1.2, 1.1 |
| 2.28 | db-pool-env-settings | `DB_POOL_SIZE` and `DB_MAX_OVERFLOW`; the docs give the sizing rule (pool per process × `GRANIAN_WORKERS`, plus workers, under Postgres `max_connections`). | 2.26 |
| 2.29 | docs/first-run-migrations | The generated README's quick start adds the first `makemigrations "initial"` and `migrate`, and says the production compose runs `migrate` before the app. | 1.13, 1.1 |
| 2.30 | docs/readme-boolean-server-default | The README's boolean example uses `default=False, server_default=false()` so it stays editable in the admin. | 2.1, 2.29 |
| 2.31 | docs/spa-build-output | The SPA guide builds into a committed `build_output/`; the image stops copying frontend `node_modules`. | — |

## Release notes for v0.2.0 (this plan's part)

- Run `makemigrations` and `migrate` once after updating: Tasks 2.8 (constraint names) and 2.25 (auth indexes) change the schema.
- Commit `migrations/` and `alembic.ini` before deploying: production runs `migrate` itself (1.13).
- Set `GRANIAN_WORKERS`, `DB_POOL_SIZE` and `DB_MAX_OVERFLOW` in `prod.env` if you tuned them.
- OAuth frontend pages read `?error=` (1.9).
