# Djast fix plan — round 3 (v0.2.0)

**Date:** 2026-12-12 · **Status:** active. The owner settled every open question on 2026-12-12.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land the fixes a framework-wide audit verified, so `v0.2.0` ships a leaner, sturdier framework with the same quick start.

**Architecture:** Three stages. Stage 1 (12 PRs after Task 1.3 was dropped; merged 2026-12-12) lays the dev and test ground and heads the chains of PRs that share files. Stage 2 (31 PRs, full tasks below) holds the remaining fixes. Stage 3 is tracked outside this repo. `v0.2.0` is tagged right after stage 3 merges.

**Tech Stack:** Copier, FastAPI, SQLAlchemy 2 async, Alembic, slowapi, redis-py, taskiq 0.12.1, Granian, nginx, Docker Compose, React admin (Vite).

**Spec:** the audit's verified report and the reviewed fix designs, kept in the owner's private audit folder. Each task below carries the decisions the implementer needs; the report is not needed to execute it.

## Decisions

**Decided (owner):**
- Every task in this plan ships in `v0.2.0`, in this order (2026-12-12, DEC-022).
- No repo CI for now (2026-12-12): Task 1.3 is dropped.
- The real Dokploy deploy no longer gates `v0.2.0` (2026-12-12, DEC-023). Dokploy may later give way to other deploy scripts; until then the Dokploy compose and nginx files stay in step with the production files.
- Tasks 1.4 and 1.5 are fixes, and the low-rated items join this round: Tasks 1.6, 2.4, 2.9, 2.10, 2.26, 2.27, 2.29, 2.30 (2026-12-12).
- Execution: the main session implements every task itself (superpowers:executing-plans), then one fresh review checks the whole stack (2026-12-12).
- OAuth callback refusals redirect to the frontend with an error code instead of answering JSON (2026-12-11; Task 1.9, replaces the 400 answers of DEC-017 and DEC-020).
- A view may commit just before `.kiq()` when the task reads what the view wrote: a documented exception to DEC-010 (2026-12-11; Task 2.17).
- A setting is added only where two real deployments differ, and some defaults stay development-friendly: Djast is a framework, not an app (2026-12-11).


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

1. A fresh machine with no `/tmp/djast-dev` runs `make dev` cleanly, and a second `make clean` exits 0. Checked in Task 1.1.
2. A Redis URL with credentials, `rediss://`, a query string or `?db=` keeps everything but the database number when the suite moves to DB 15. Test in Task 1.4.
3. Cancelling at the provider during a **link** returns to the link page, not the login page, and leaves no linked account. Test in Task 1.9.
4. A user who already put `?socket_timeout=` in a Redis URL keeps their value over the new code default. Test in Task 1.11.
5. A deploy with no committed migrations, or a failing one, stops before the app starts, and `logs migrate` says why. Checked in Task 1.13.
6. A model whose Enum column with int values is excluded or read-only still registers in the admin. Test in Task 2.2.
7. A bulk delete where one record's `before_delete` refuses deletes nothing, and no `after_delete` runs. Test in Task 2.3.
8. A Postgres database migrated before the constraint naming change gets no operations from `makemigrations`. Checked in Task 2.8.
9. An app whose `models.py` fails to import makes `makemigrations` write nothing and `migrate` exit 1. Test and check in Task 2.11.
10. A settings check is tested with every value it reads passed explicitly, so a project's own `dev.env` cannot change the result. Tests in Task 2.24.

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

### Task 1.3: Repo CI — dropped

Dropped by the owner on 2026-12-12: no repo CI for now. The test setup's false comment ("CI runs it once per mode") is corrected in Task 1.4, which edits the same file.

### Task 1.4: The test suite uses its own Redis database

**Files:** Modify `template/app/conftest.py`, `docs/testing.md`. Create `template/app/djast/tests/test_suite_isolation.py`.

- [ ] **Step 1: Write the failing tests.**
  - `test_suite_redis_is_not_the_apps`: with `app = Settings()` (a fresh env read): `settings.REDIS_URL == settings.RATE_LIMIT_REDIS_URL`; `settings.REDIS_URL not in {app.REDIS_URL, app.RATE_LIMIT_REDIS_URL}`; the auth client's and the limiter storage's `connection_kwargs['db']` equal the db parsed from `settings.REDIS_URL`.
  - `test_test_redis_url_swaps_only_the_db` (`from conftest import _test_redis_url`, `TEST_REDIS_URL` unset, `app_urls=[]`): `rediss://:pw@cache.example.com:6380/1?ssl_cert_reqs=none` → same with `/15`; `redis://redis:6379` → `redis://redis:6379/15`; `redis://redis:6379?db=1` → `redis://redis:6379/15`; `unix:///run/redis.sock?db=1` raises `RuntimeError`; with `TEST_REDIS_URL=redis://other:6379/0` it returns that.
  - `test_test_redis_url_refuses_an_app_db`: `_test_redis_url('redis://redis:6379/1', ['redis://redis:6379/15', 'memory://'])` raises (the `memory://` entry is skipped); `TEST_REDIS_URL` equal to an app URL raises; app URLs on DB 1 and 2 return the DB 15 URL.
- [ ] **Step 2: Run, expect FAIL** (`ImportError` on `_test_redis_url`; the first test's assertions fail).
- [ ] **Step 3: Implement `_test_redis_url(url: str, app_urls: list[str]) -> str`** in `conftest.py`: `TEST_REDIS_URL` if set; else rebuild with `urllib.parse` keeping scheme, credentials, host, port and query, path `/15`, dropping any `db` query key. A scheme other than `redis`/`rediss` raises `RuntimeError` naming `TEST_REDIS_URL`; so does a result whose (host, port, db), read with `redis.connection.parse_url`, matches a redis app URL. Import `settings` above `import main` and set `settings.REDIS_URL = settings.RATE_LIMIT_REDIS_URL = _test_redis_url(...)` first, because the auth and limiter clients bind at import. `redis_cleanup` flushes that one URL. Leave the task broker alone. In the header comment, "and CI runs it once per mode" becomes "so run it once per mode".
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `testing.md`: the suite uses Redis DB 15 of `REDIS_URL` so it never deletes the app's data; set `TEST_REDIS_URL` for a Redis that allows only DB 0, a unix socket, or one whose DB 15 is in use.

**Existing projects:** port `conftest.py`.

### Task 1.5: SQLite enforces foreign keys and real savepoints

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

### Task 1.6: Auth regression tests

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

## Stage 2 — remaining fixes

Stage 1 merged on 2026-12-12 (#43–#56). Each row is one branch and PR, stacked in this order; its full task follows the table. "After" names the tasks whose code or text it builds on.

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

### Task 2.1: The admin edits a NOT NULL column that has a plain default

**Depends on:** 1.8. **Files:** Modify `template/app/djast/db/models.py` (`ColumnMeta`, `columns_meta`), `template/app/admin/utils/registry.py` (`_introspect_fields`, the non-editable comment in `_register_entry`), `template/app/admin/tests/test_registry.py`, `template/app/admin/tests/test_model_defaults.py`, `docs/admin.md`.

- [ ] **Step 1: Write the failing tests.** Test model `_TestServerDefaults` in `test_registry.py`: `featured: bool` (`default=False, server_default=false()`), `status: String(20)` (`default="draft", server_default="draft"`), `only_server: String(20)` (`server_default="x"`).
  - `test_registry.py::test_a_server_default_column_with_a_plain_default_is_editable`: `featured` and `status` are editable and in `entry.write_schema.model_fields`; `only_server` is not editable.
  - `test_model_defaults.py::test_a_server_default_column_with_a_plain_default_saves_what_is_sent`: register `_TestServerDefaults` on a fresh `AdminSite` (fixtures `schema`, `db_session`, rollback on teardown). `create_record({"featured": True, "status": "published"})` saves `(True, "published")`; `update_record` to `{"featured": False, "status": "archived"}` saves `(False, "archived")`; `create_record({"status": ""})` saves status `"draft"` and only_server `"x"`.
- [ ] **Step 2: Run, expect FAIL** (both columns read-only; create saves `(False, "draft")`).
- [ ] **Step 3: Implement.** `ColumnMeta` gets `has_scalar_default: bool = False` as its last field (existing constructors keep working); `columns_meta` sets it to `has_default and column.default.is_scalar`. In `_introspect_fields` a server-default column is read-only only when `col.has_server_default and not col.nullable and not col.has_scalar_default`. Update the comment that lists the non-editable fields.
- [ ] **Step 4: Run, expect PASS.** `test_server_default_not_editable` and `test_write_schema_excludes_non_editable` still pass. Full suite both modes; `test_model_defaults.py` also on Postgres (`server_default=false()` compiles to `0` on SQLite and `false` on Postgres).
- [ ] **Step 5: Docs.** `docs/admin.md`, after the paragraph on create defaults: "Read-only fields: the primary key, columns with `onupdate`, and NOT NULL columns with a `server_default` but no plain `default=` value (a callable does not count), such as `created_at`. To edit such a column in the admin, give it `default=<value>` as well."

**Existing projects:** none. To keep such a column read-only, drop its plain `default=` or list it in `exclude_fields`.

### Task 2.2: Enum columns with int values send their options as text

**Depends on:** 2.1. **Files:** Modify `template/app/admin/utils/registry.py` (`_resolve_admin_type`, `_enum_options`, `_introspect_fields`, `_register_entry`), `template/app/admin/tests/test_registry.py`, `docs/admin.md`.

- [ ] **Step 1: Write the failing tests.** Test model `_TestIntEnumItem`: `priority` (IntEnum `Priority`, `LOW=1, HIGH=2`, column `SAEnum(Priority, native_enum=False, length=8)`, `default=Priority.LOW`); `level` (plain Enum `Level`, `LOW=1, HIGH=2`, same column type, NOT NULL, no default); `level_opt` (same type, nullable); `rank: Mapped[int]`. Registered with `field_options={"rank": [1, 2]}`. `native_enum=False` keeps Postgres runs from creating ENUM types.
  - `test_int_enum_options_are_text_so_the_schema_validates`: the options of `priority`, `level` and `rank` are each `["1", "2"]`; `admin.schemas.SchemaResponse.model_validate(fresh_registry.get_schema())` does not raise. Registering the model on a second fresh `AdminSite` with `exclude_fields={"level_opt"}` does not raise.
  - `test_an_enum_with_int_values_saves_the_option_text`: for `entry.write_schema` and `entry.update_schema`, `{"priority": "2", "level": "2", "level_opt": None, "rank": 1}` validates to `(Priority.HIGH, Level.HIGH, None)`; with `"level_opt": "1"` it gives `Level.LOW`; `"level": "3"` raises `ValidationError`.
- [ ] **Step 2: Run, expect FAIL** (`string_type` error from the schema response; the enum error on `"2"`).
- [ ] **Step 3: Implement.** `_enum_class(col) -> type[enum.Enum] | None`, used by `_resolve_admin_type` and `_enum_options`. `_introspect_fields` sends options as text: `[str(o) for o in options] if options else None`. In `_register_entry`, after the `optional` step: `enums = {c.name: cls for c in model_class.columns_meta(schema_exclude) if (cls := _enum_class(c))}`. Build it from `schema_exclude`: a validator that names a field the schema lacks raises `PydanticUserError` at startup. When `enums` is not empty, `base_schema = create_model(f"{model_class.__name__}AdminSchema", __base__=base_schema, __validators__={"_enum_from_form": field_validator(*enums, mode="before")(member_from_text)})`. `member_from_text(cls, v, info)` closes over `enums`: for a `str` it returns the first member of `enums[info.field_name]`, in definition order, whose `str(member.value) == v`; anything else passes through. The write and update schemas inherit it; `Model.get_schema` is unchanged.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `docs/admin.md`, the Enum paragraph: the options are sent as text and saved as the matching member.

**Existing projects:** none.

### Task 2.3: Admin bulk delete goes through the session

**Depends on:** 2.2. **Postgres.** **Files:** Modify `template/app/admin/utils/crud.py` (`bulk_delete_records`, the `sa_delete` import), `docs/admin.md` (the bulk-delete row), `docs/models.md` (the `delete_all` example); create `template/app/admin/tests/test_bulk_delete.py`.

- [ ] **Step 1: Write the failing tests.** Test models: `_TestOrder` (`paid: bool`, default `False`; `lines = relationship("_TestOrderLine", cascade="all, delete-orphan")`) and `_TestOrderLine` (`order_id` foreign key without `ON DELETE`). Module-level listeners on `_TestOrder`: `before_delete` raises `ValueError("A paid order cannot be deleted.")` when `paid`; `after_delete` appends the id to a list the fixture clears. The fixture registers `_TestOrder` on a fresh `AdminSite` (`schema`, `db_session`) and rolls back on teardown, so `DROP TABLE` does not hang on Postgres. Each test calls `db_session.expunge_all()` before the delete.
  - `test_bulk_delete_runs_the_delete_listeners`: two unpaid orders; the result is 2, the recorded ids equal both ids, and no `_TestOrder` row is left.
  - `test_bulk_delete_cascades_like_single_delete`: one order with two lines; `bulk_delete_records([order.id])` returns 1 and no `_TestOrderLine` row is left.
  - `test_a_listener_refusal_stops_the_batch`: create the unpaid order, then the paid one (lower id first), one line each; `bulk_delete_records([unpaid.id, paid.id])` raises `ValueError` matching "A paid order cannot be deleted." and the `after_delete` list stays empty.
- [ ] **Step 2: Run, expect FAIL**, on SQLite and on Postgres: no listener runs; SQLite leaves 2 orphan lines and Postgres raises `IntegrityError`; the refusal test gets 2 and no error.
- [ ] **Step 3: Implement.** After casting the ids: `records = (await session.scalars(select(model).where(pk_col.in_(cast_ids)).order_by(pk_col))).all()`; then `with session.no_autoflush:` call `await session.delete(record)` for each, then one `await session.flush()`, and return `len(records)`. `no_autoflush` is required: each `delete` lazy-loads its cascade collections, and that query would autoflush the rows already deleted, so their `after_delete` would fire before a later refusal. A refusal raises `ValueError`, which the view turns into a 400, and the request's session rolls the batch back. Drop the unused `sa_delete` import. Keep the monkeypatched view test in `test_views.py`.
- [ ] **Step 4: Run, expect PASS**; full suite both modes, plus `test_bulk_delete.py` on Postgres.
- [ ] **Step 5: Docs.** `docs/admin.md`, the bulk-delete row: each record is deleted like a single delete, and one refusal deletes nothing. `docs/models.md`, the `delete_all` comment: one SQL `DELETE`; no delete listeners or ORM cascades run.

**Existing projects:** `before_delete` and `after_delete` listeners on admin-registered models now also run for bulk delete, and a refusal turns the request into a 400 that deletes nothing. A `relationship()` without delete cascade over a NOT NULL foreign key with database `ON DELETE CASCADE` needs `passive_deletes=True`; without it bulk delete now fails with 409, as single delete already does.

### Task 2.4: Every admin route refuses anonymous and non-staff users

**Depends on:** 1.5. **Files:** Modify `template/app/admin/tests/test_views.py`. Test-only.

- [ ] **Step 1: Write the test.** `_gated_admin_routes()` lists every `APIRoute` in `admin.views.router.routes` except `/config/` and `/login/`, pairing each method with its path formatted with `app="Auth"`, `model="User"`, `record_id=1` (8 routes today). `test_every_admin_route_refuses_anonymous_and_non_staff_users`, parametrized over that list, sends each request without a body (FastAPI resolves the auth dependency before it validates the body): 401 without a token; 403 with detail "Admin access required." with a token from `_create_regular_user`. A new route is covered without editing a list.
- [ ] **Step 2: Run, expect PASS** (it guards current behaviour). Then prove it can fail: swap one handler's `Depends(get_admin_user)` for `get_current_user`, run, expect FAIL, and revert.
- [ ] **Step 3:** Full suite both modes.

**Existing projects:** none.

### Task 2.5: The admin shows the server's error message

**Files:** Modify `template/app/admin/frontend/src/api/client.ts` (`handleResponse`), `src/components/screens/DetailScreen.tsx` (password error, error div), `src/components/shared/ChangePasswordModal.tsx`, `src/main.tsx`; rebuild `template/app/admin/frontend/build_output/` (all of `assets/` gets new hashed names: the index and `JsonEditor` chunks import each other by name).

There is no frontend test runner: the browser checks are the tests (precedent: the 2026-12-08 sign-in check). Run them with Playwright on a fresh `make dev` from the branch, at `http://localhost:8001/admin`, as a staff user.

- [ ] **Step 1: Run the checks on the current bundle, expect FAIL.**
  - B1: on a user's detail page, Change password with `weakpass` twice: `#root` is empty and the console shows React error #31.
  - B2: mock `GET .../admin/schema/` to return app `Test`, model `Thing` (`id` integer read-only, `data` json), mock `GET .../admin/Test/Thing/1/` to return `{id: 1, data: {a: 1}}`, abort requests for `/admin/assets/JsonEditor-*.js`; open `/admin/Test/Thing/1`: `#root` is empty.
  - B3: user menu → Change Password, correct current password, a 120-character new password twice: the page goes blank.
  - B4: mock the user list to answer 422 `{detail: [{loc: ["query", "page"], msg: "Input should be greater than or equal to 1", type: "x"}]}`: the toast reads `[object Object]`.
- [ ] **Step 2: Implement.** `handleResponse`: `const body = await res.json().catch(() => null); const detail = body?.detail;` The message is the `msg` of each item joined by newlines for a list (`e?.msg ?? String(e)`), the string for a string, otherwise `res.statusText`; throw `new Error(message || res.statusText)` and keep `err.detail = detail` raw, because `DetailScreen` maps it to fields. The password errors in `DetailScreen` and `ChangePasswordModal` use `err.message || 'Failed to change password'`. Their error divs get `whitespace-pre-line`. `main.tsx` gets a class `ErrorBoundary` (`getDerivedStateFromError` sets `failed`) whose fallback shows "Something went wrong." and a `btn-secondary` Reload button (`location.reload()`); it wraps `<App />`.
- [ ] **Step 3: Rebuild** (`npm ci && npm run build` in `template/app/admin/frontend`), `make dev`, run the checks, expect PASS: B1 shows "Password does not meet strength requirements" and no page error; B2 shows "Something went wrong." with Reload, and after removing the abort, Reload renders the JSON editor; B3 shows "String should have at most 100 characters" in the open modal; B4's toast reads "Input should be greater than or equal to 1".
- [ ] **Step 4:** Full suite both modes (`test_spa.py` globs the asset names).

**Existing projects:** none beyond the rebuilt bundle. A project that edited the admin source runs `npm ci && npm run build` in `app/admin/frontend`.

### Task 2.6: Empty nullable fields save NULL in the admin

**Depends on:** 2.5, 2.1. **Files:** Modify `src/components/screens/DetailScreen.tsx` (`getFormValues`, `FieldInput`), `template/app/admin/tests/test_model_defaults.py` (docstring and two tests), `docs/admin.md`, `proto/decisions.md`; rebuild `build_output/`.

- [ ] **Step 1: Write the pins** in `test_model_defaults.py` (they pass before and after; they hold the documented contract). Model `_TestNullableDefaults` (`note: str | None`, `String(20)`, `default="preset"`; `seen: str | None`, `String(20)`), fixture like `defaults_entry`.
  - `test_null_in_a_nullable_column_gets_its_default_on_create`: `create_record(..., {"note": None, "seen": None})` saves `note == "preset"`, `seen is None`.
  - `test_null_clears_a_nullable_column_on_update`: create with `{"note": "a", "seen": "b"}`, update with both `None`: both are `None`.
  Update the module docstring: an empty field in a nullable column is sent as `null`, not `""`.
- [ ] **Step 2: Run the browser checks on the current bundle, expect FAIL.**
  - B1: log in from a second browser context to make a spare refresh token; open it in Auth › RefreshToken and Save unedited: 422 on `used_at` and `revoked_at`.
  - B2: on that token, save `revoked_at` = `2026-01-01T00:00:00Z` (200), reopen, clear it, save: 422.
  - B3: mock schema `Test/Thing` with `id` (integer, read-only), `note` (string), `flag` (boolean), `status` (select `["a","b"]`), `kind` (select, required, `["x","y"]`), `mode` (select, required, `["a","b"]`), `level` (select, required, `[1, 2]`); one regex handler on `/api/v1/admin/Test/Thing/` answers the list, `1/`, and echoes PUT and POST bodies. Record `{id: 1, note: null, flag: null, status: null, kind: "legacy", mode: "", level: 2}`; Save unedited: the PUT body is `{note: "", flag: false, status: "a", kind: "x", mode: "a", level: "2"}`.
- [ ] **Step 3: Implement.** `getFormValues`: a boolean read from a `<select>` is `null` for `""`, else `value === "true"`; a checkbox stays `input.checked`; any other field sends `null` when it is empty and not required, else its value. `FieldInput`'s select: `current = String(value ?? "")`, `opts = (field.options ?? []).map(String)`; render `<option value="">—</option>` when the field is not required; render the stored value as its own first option when `!opts.includes(current) && (current !== "" || (field.required && !isNew))`. A boolean that is not required becomes a select (`—` / Yes / No, `defaultValue={String(value ?? "")}`, `disabled={!field.editable}`); a required boolean keeps `BooleanField`.
- [ ] **Step 4: Rebuild, `make dev`, run the checks, expect PASS.** B1: the PUT sends the three fields as `null`, answers 200, and GET returns them `null`. B2: the clear saves `null`. B3: the PUT body deep-equals `{note: null, flag: null, status: null, kind: "legacy", mode: "", level: "2"}`, and the `level` select has exactly 2 options. B4: `flag` Yes and `status` b → `flag === true`, `status === "b"`; `flag` — → `flag === null`. B5: Add New, save all empty: `note`, `flag`, `status` are `null`, `kind === "x"`, `mode === "a"`. Full suite both modes.
- [ ] **Step 5: Docs.** `docs/admin.md`, the defaults paragraph: on create and update, an empty field in a nullable column saves `NULL`; on create a nullable column's `default` (or `server_default`) applies when it is left empty. A nullable yes/no field is a —/Yes/No select.
- [ ] **Step 6: DEC.** Admin form: an empty field in a nullable column means NULL; on create the column default applies. Precedent: Django's `empty_value=None`. The per-column choice of nullable versus NOT NULL `default=""` is the configuration, so no setting.

**Existing projects:** a nullable text field left empty in the admin is now stored as `NULL`, not `""`. A project that relies on `""` makes that column NOT NULL with `default=""`. Rows already holding `""` keep it until they are saved again from the admin.

### Task 2.7: Admin links and sort headers work from the keyboard

**Depends on:** 2.6. **Files:** Modify `src/components/layout/Sidebar.tsx`, `src/components/layout/TopBar.tsx`, `src/components/screens/ListScreen.tsx`; rebuild `build_output/`.

- [ ] **Step 1: Run the checks on the current bundle (Playwright, width 1280, `/admin/Auth/User`), expect FAIL.** B1: sidebar entries have no `href`, and Tab never focuses one. B2: sort headers are not focusable. B3: the first data cell holds no link. B4: the breadcrumb is not a link.
- [ ] **Step 2: Implement.**
  - `Sidebar.tsx`: each entry is `<Link to={`/${appName}/${modelName}`} aria-current={isActive ? 'page' : undefined} onClick={closeOnMobile}>` with the same classes; drop `useNavigate`. The closed drawer is `-translate-x-full max-lg:invisible` with `transition-[transform,visibility]`, so its links leave the Tab order while closing still slides.
  - `TopBar.tsx`: the breadcrumb is a `<Link to={`/${app}/${model}`}>`; drop `useNavigate`.
  - `ListScreen.tsx`: `recordPath(row)` gives `/${app}/${model}/${row[pkField]}`, used by `handleRowClick` and by a `<Link to={recordPath(row)} onClick={e => e.stopPropagation()}>` in the first data cell, whose text is the cell value, or the primary key when the value is `""`. Rows keep their `onClick`. Each `th` keeps its `onClick`, gets `aria-sort`, and wraps its label and chevron in a handler-less `<button type="button" className="uppercase cursor-pointer">`.
- [ ] **Step 3: Rebuild, `make dev`, run the checks, expect PASS.**
  - B1: every `a.sidebar-link` has an `href` such as `/admin/Auth/RefreshToken`; Tab reaches them; Enter navigates; the active one has `aria-current="page"`; a focused link's `outline-style` is not `none`.
  - B2: Enter on the `id` header gives `aria-sort="ascending"` and `ordering=id`, then `descending` and `-id`, then neither; a click on the header's padding sorts once; the button's `text-transform` is `uppercase`.
  - B3: the first cell holds `<a href="/admin/Auth/User/<id>">`; Enter opens it; Ctrl+click opens a new tab and leaves the page on the list; a click elsewhere in the row opens the record and adds one history entry; a mocked RefreshToken row `{id: 5, key: ""}` gets link text `5`.
  - B4: the breadcrumb `User` is `<a href="/admin/Auth/User">`. At width 800 with the drawer closed, every `a.sidebar-link` is `visibility: hidden` and the first Tab lands on the menu button; open the drawer and a link takes focus; clicking a link closes the drawer, and 350 ms later the links are hidden again.
- [ ] **Step 4:** Full suite both modes.

**Existing projects:** none beyond the rebuilt bundle.

### Task 2.8: Unnamed constraints get PostgreSQL's default names

**Depends on:** 2.1. **Files:** Modify `template/app/djast/db/models.py` (the `sqlalchemy` import, `Base`), `docs/models.md` (end of "Using `Base` directly"), `proto/decisions.md`; create `template/app/djast/tests/test_constraint_names.py`.

- [ ] **Step 1: Write the failing tests.**
  - `test_unnamed_constraints_get_postgres_default_names`: `EmailAddress.__table__.primary_key.name == "auth_email_address_pkey"`; its foreign keys are named `["auth_email_address_user_id_fkey"]`; `User.__table__.primary_key.name == "auth_user_pkey"`; `"uq_oauth_provider_user"` is among `OAuthAccount.__table__.constraints` names (explicit names kept); `"ix_auth_email_address_email"` is among `EmailAddress.__table__.indexes` names (index names unchanged).
  - `test_a_migration_adds_an_unnamed_unique_constraint_on_sqlite`: sync `create_engine("sqlite://")`, `MigrationContext.configure(conn, opts={"target_metadata": Base.metadata, "render_as_batch": True})`, `Operations(ctx)`; `op.create_table("probe", id, name)`, then in `batch_alter_table("probe")` `create_unique_constraint(None, ["name"])`. The inspector's unique-constraint names are `["probe_name_key"]`.
- [ ] **Step 2: Run, expect FAIL** (the names are `None`; `ValueError: Constraint must have a name`).
- [ ] **Step 3: Implement.** `Base` gets `metadata = MetaData(naming_convention={"ix": "ix_%(column_0_label)s", "uq": "%(table_name)s_%(column_0_N_name)s_key", "fk": "%(table_name)s_%(column_0_N_name)s_fkey", "pk": "%(table_name)s_pkey"})`, with a two-line comment: these are PostgreSQL's own default names, so existing databases see no change; keep `ix`, or `index=True` indexes lose their names. No `ck` key: autogenerate never detects unnamed check constraints. `env.py` already passes `Base.metadata`, so it does not change.
- [ ] **Step 4: Run, expect PASS**; full suite both modes. On a scratch project migrated on Postgres before the change, `makemigrations` after it finds no operations.
- [ ] **Step 5: Docs.** `docs/models.md`, a short "Constraint names" paragraph at the end of "Using `Base` directly": unnamed unique, foreign-key and primary-key constraints get PostgreSQL's default names, so migrations can add them on SQLite and drop them on downgrade.
- [ ] **Step 6: DEC.** `Base.metadata` names unnamed constraints the way PostgreSQL does; no `ck` key.

**Existing projects:** run `makemigrations` once and read the file. On Postgres expect no operations, except a one-time drop and re-create of a unique constraint whose name is longer than 63 characters (keep it). A SQLite dev database may get `create_unique_constraint` lines for constraints it already has: delete them, or rebuild the SQLite file, before committing. Older migration files with `drop_constraint(None, ...)` still cannot be downgraded.

### Task 2.9: `Manager.get()` asks for one row; the Manager tests run

**Depends on:** 2.8. **Postgres.** **Files:** Rename `template/app/djast/tests/model_manager.py` to `test_model_manager.py` (`git mv`) and modify it; modify `template/app/djast/db/models.py` (`Manager.get`), `docs/models.md`, `proto/decisions.md`.

- [ ] **Step 1: Make the file collect.** `python -m pytest --collect-only -q djast/tests` lists 0 Manager tests. `git mv` it to `test_model_manager.py`. Its docstring loses the run-by-path line and the in-memory SQLite claim. Its own engine and session fixtures become `session(schema, db_session)`, which yields `db_session` and then awaits `db_session.rollback()`, so the file follows `TEST_DATABASE_URL`; drop the imports that become unused. Rename `test_concurrent_get_or_create_scenario` to `test_get_or_create_twice_returns_the_first_row` (it runs sequentially). Collect again: 59 tests; run them both modes and on Postgres; fix any that only passed on their own in-memory engine and say which in the worklog.
- [ ] **Step 2: Write the failing tests.**
  - `TestManagerQueryOperations::test_get_fetches_one_row_when_several_match`: a `before_cursor_execute` listener on `populated_session.bind.sync_engine` records statements (removed in a `finally`). `SampleUser.objects(populated_session).get(is_active=True)`, which matches Alice and Bob, returns one of them, and the one recorded statement that names `sample_user` contains `LIMIT`.
  - `TestManagerEdgeCases::test_get_or_create_returns_the_existing_row_after_a_unique_conflict`: create `Prior` (`prior@example.com`) and `Winner` (`race@example.com`, name `Winner`); monkeypatch `Manager.get` with a wrapper that returns `None` on its first call and delegates afterwards, counting calls. `get_or_create(email="race@example.com", defaults={"name": "Loser"})` returns created `False`, the winner's id and name `Winner`; the wrapper ran twice; `Prior` still exists (the savepoint kept earlier work).
  - `TestManagerEdgeCases::test_update_or_create_updates_the_existing_row_after_a_unique_conflict`: the same setup; `update_or_create` returns created `False`, the winner's id and name `Loser`; the wrapper ran twice; `Prior` still exists.
- [ ] **Step 3: Run, expect FAIL** for the `LIMIT` test; the two conflict tests guard existing behaviour and pass.
- [ ] **Step 4: Implement.** `get()` builds `self._base_query().filter_by(**kwargs).limit(1)`. Docstring: for lookups on a unique column, or a combination the database keeps unique; with several matches it returns one of them, which one is undefined; use `filter()` to see them all. `get_or_create` and `update_or_create` inherit this.
- [ ] **Step 5: Run, expect PASS**; collection gives 62; full suite both modes and on Postgres.
- [ ] **Step 6: Docs.** `docs/models.md`, the `get` example: "Get the row matching a unique field (or fields): None if not found. If several match you get one of them; use filter() for those." The `update_or_create` example: "Look up by fields that identify one row. With several matches, update_or_create updates one of them."
- [ ] **Step 7: DEC.** `Manager.get()` adds `LIMIT 1` and is for unique lookups; a strict `get()` that raises on several matches is not added now.

**Existing projects:** none. App code that calls `get()` on a non-unique filter switches to `filter()`.

### Task 2.10: `get_schema(partial=True)`; the quickstart runs in the app container

**Depends on:** 2.9, 1.1. **Postgres.** **Files:** Modify `template/app/djast/db/models.py` (`get_schema`), `template/app/djast/templates/module/schemas.py` (docstring), `docs/models.md`, `docs/quickstart.md`, `docs/conventions.md`, `docs/admin.md`; create `template/app/djast/tests/test_get_schema.py`.

- [ ] **Step 1: Write the failing test** `test_partial_schema_fields_are_optional_but_not_nullable`: `P = auth.models.RefreshToken.get_schema(exclude={"id"}, partial=True)`. `P().model_dump(exclude_unset=True) == {}`; `P(key="k")` dumps `{"key": "k"}`; `P(used_at=None)` dumps `{"used_at": None}`; `P(key=None)`, `P(user_id=None)` and `P(key="")` each raise `ValidationError`; `P.model_json_schema()` builds. `RefreshToken.get_schema(exclude={"id"})()` still raises `ValidationError`.
- [ ] **Step 2: Run, expect FAIL** (`TypeError`: unexpected keyword `partial`).
- [ ] **Step 3: Implement.** `get_schema(cls, exclude=None, *, partial: bool = False)`; the default becomes `None` when `col.nullable or partial`. A NOT NULL column keeps its non-optional type, so an omitted field stays unset, an explicit `null` is a 422, and length limits stay. Docstring: dump a partial schema with `model_dump(exclude_unset=True)`.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.**
  - `docs/models.md`, "Generating Pydantic Schemas": an `AuthorUpdate = Author.get_schema(exclude={...}, partial=True)` example and the `exclude_unset=True` rule; the `Author.posts` example gets `cascade="all, delete-orphan"` and one sentence on why. `module/schemas.py` docstring: an `ItemUpdate` line with `partial=True`.
  - `docs/quickstart.md`: step 2 is `docker compose exec app python manage.py startapp myapp`, plus "every `manage.py` and `pytest` command in this guide runs in the app container this way"; every later `manage.py`/`pytest` command and the summary table get the `docker compose exec app` prefix; email mode is `docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest`. The first `makemigrations` creates `migrations/`, `alembic.ini` and a migration for every model, the auth tables included. Step 3 shows `urls.py` with the existing auth and admin lines kept. `Author.posts` gets the cascade; the update schemas use `partial=True`. The step-10 test creates `Author(name="Jane", email="jane@example.com")`, then the post with `author_id=author.id`, and requests `/api/v1/myapp/posts`.
  - `docs/conventions.md`: "All commands run inside the app container: prefix each with `docker compose exec app`." `docs/admin.md`: the `manage.py` command in its setup section gets the prefix.
- [ ] **Step 6: Walk the quickstart verbatim** in a scratch project with its own folder name (not the shared instance), both modes, and `myapp/tests` with `TEST_DATABASE_URL` on Postgres. Before: the step-10 test fails (`NOT NULL constraint failed: myapp_post.author_id`). After: 200 and the titles are `["hello"]`. Through `/docs`: `PATCH /authors/1 {"name": "Bobby"}` gives 200, `{"name": null}` gives 422, and deleting an author with a post gives 204.

**Existing projects:** none required. To use the flag, copy the `get_schema` signature and the `or partial` condition into `app/djast/db/models.py`, then build PATCH schemas with `partial=True` and dump them with `exclude_unset=True`.

### Task 2.11: makemigrations imports every app's models, or stops

**Depends on:** 1.7, 2.10. **Files:** Modify `template/app/djast/utils/discovery.py`, `template/app/djast/templates/alembic_env.py`, `template/app/djast/commands/makemigrations.py` (`run`), `template/app/djast/commands/shell.py`, `template/app/djast/db/models.py` (`__tablename__`), `template/app/djast/tests/test_discovery.py`, `template/app/djast/tests/test_makemigrations.py`, `docs/models.md`, `docs/conventions.md`, `proto/decisions.md`.

- [ ] **Step 1: Write the failing tests.** In `test_discovery.py`, a fixture `probe_root`: `monkeypatch.syspath_prepend(tmp_path)`, `monkeypatch.setattr(discovery, "ROOT_DIR", tmp_path)`, `importlib.invalidate_caches()`, and on teardown pop every `sys.modules` key starting with `djprobe_disc_`.
  - `test_import_app_models_raises_on_broken_models`: `djprobe_disc_broken/models.py` is `import djprobe_missing_dependency`; `discovery.import_app_models()` raises `ImportError` matching `djprobe_disc_broken\.models`.
  - `test_import_app_models_finds_models_package_and_file`: `djprobe_disc_pkg/models/__init__.py` (`MARKER = 1`), `djprobe_disc_file/models.py` (`MARKER = 2`), and `djast/models.py` that raises `RuntimeError`. The result's keys are `{"djprobe_disc_pkg", "djprobe_disc_file"}` and `result["djprobe_disc_pkg"].MARKER == 1`.
  - `test_models_package_submodule_tables_take_the_app_prefix`: with `fget = models.Base.__dict__["__tablename__"].fget`, a class whose `__module__` is `shop.models.product` gets `shop_label` (today `models_label`); `shop.models` gives `shop_label`, `admin.tests.test_registry` gives `tests_label` and `models` gives `models_label`, unchanged. No class joins `Base.metadata`.
  - `test_makemigrations.py::test_makemigrations_stops_before_alembic_when_models_fail`: `tmp_path` has no `alembic.ini` and holds `djprobe_mm_broken/models.py` (the same broken import); patch `makemigrations.ROOT_DIR` and `discovery.ROOT_DIR`, prepend the path, and replace `makemigrations.subprocess.run` and `makemigrations.command.revision` with recorders. `ImportError` matching `djprobe_mm_broken.models` is raised, neither recorder was called, and `tmp_path / "migrations"` does not exist. Pop the `djprobe_mm_` modules on teardown.
- [ ] **Step 2: Run, expect FAIL** (`AttributeError`; `models_label`; the init runs, then `FileNotFoundError`).
- [ ] **Step 3: Implement.** `import_app_models()` in `discovery.py`: for each sorted directory in `ROOT_DIR` not in `SKIP_DIRS` that holds `models.py` or `models/__init__.py`, import `<dir>.models`; any exception becomes `ImportError(f"Cannot import {name}: {e}")` raised from it; return `{dir: module}`. Call it as the first statement of `makemigrations.run()` (before the Alembic init, so a broken import writes nothing), in `alembic_env.py` instead of `load_models()` (drop `import importlib`), and in `shell.run()` instead of `discover_apps()`, which is deleted. In `Base.__tablename__`, strip a trailing `.models` from the parent module before taking its last part.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Manual check** on a scratch project: `import missing_dep_xyz` in an app's `models.py` makes `makemigrations` exit 1 with "Cannot import <app>.models" and write no file; moving a migrated app's models into `models/product.py` with `from .product import *` in `models/__init__.py` makes `makemigrations` find no table change. `migrate` with the broken import also exits 1.
- [ ] **Step 6: Docs.** `docs/models.md`, the models row and one paragraph: models live in `models.py`, or in a `models/` package whose `__init__` imports its submodules; a failing import stops `makemigrations`, and `migrate` in projects whose `migrations/env.py` comes from this version. `docs/conventions.md`, the models line, the same.
- [ ] **Step 7: DEC.** makemigrations refuses a partial model set; models packages are supported and take the app prefix.

**Existing projects:** none required: `makemigrations` imports every app's models itself. Optional: in `migrations/env.py`, replace `load_models()` with `from djast.utils.discovery import import_app_models` and `import_app_models()`, so `migrate` also stops on a broken import. Run `grep -rn "models_" app/ --include=*.py`: a class in `<app>/models/<file>.py` that owns a `models_<x>` table, or a `ForeignKey("models_<x>.id")` that points at one, gets `__tablename__ = "models_<x>"`, or the table is renamed at the `makemigrations` prompt and the foreign keys updated.

### Task 2.12: `startapp` refuses names that would hide a Python module

**Files:** Modify `template/app/djast/commands/startapp.py`, `template/app/djast/tests/test_commands.py`, `docs/conventions.md` (the naming rules).

- [ ] **Step 1: Write the failing tests.**
  - `test_startapp_refuses_module_name_conflicts`, parametrized over `email`, `json`, `redis`, `main`, with `startapp.ROOT_DIR` patched to `tmp_path`: `SystemExit` whose message contains `conflicts`, and no `tmp_path / name` folder.
  - `test_startapp_allows_namespace_package_name`: an empty `tmp_path/ns/djprobe_ns` on `sys.path` (`syspath_prepend`, `invalidate_caches`), `ROOT_DIR` = `tmp_path/root` holding `djast/templates/module/__init__.py`; `startapp.run("djprobe_ns")` raises nothing and creates `root/djprobe_ns/__init__.py`. Pop `djprobe_ns` on teardown.
  - `test_startapp_existing_folder_exits_nonzero`: an existing `tmp_path/shop` gives `SystemExit` with "already exists".
- [ ] **Step 2: Run, expect FAIL** (no `SystemExit`).
- [ ] **Step 3: Implement.** After the "already exists" check: `spec = importlib.util.find_spec(module_name)`; when `spec` and `spec.origin` are not `None`, `raise SystemExit(f"Error: '{module_name}' conflicts with the Python module at {spec.origin}. An app with this name would hide it for the whole project. Pick another name.")`. `find_spec` raises `ValueError` for a module imported without a spec (`__main__`): refuse that name too. `origin` `None` is a namespace package (`manage.py` puts `/` on `sys.path`, so top-level folders such as `/home` resolve that way): allowed, with a `ponytail:` comment that installed namespace packages also pass and none ship by default. Every refusal and the copy failure become `raise SystemExit(msg)`, so they exit 1.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `docs/conventions.md`, the naming rules: an app name must not match a Python module the project imports (stdlib, an installed package, or a file in `app/` such as `main`).

**Existing projects:** none.

### Task 2.13: The generated `.gitignore` anchors directory patterns at the root

**Files:** Modify `template/.gitignore`.

- [ ] **Step 1: Reproduce** on the host: `d=$(mktemp -d); copier copy --vcs-ref=HEAD . $d/p --defaults --trust; cd $d/p && git init -q`. `git check-ignore -q --no-index` reports each of these as ignored: `app/lib/models.py`, `app/build/x.py`, `app/dist/x`, `app/env/models.py`, `app/logs/models.py`, `app/out/x`, `app/coverage/x`, `app/var/x`, `app/target/x`, `app/instance/x`, `app/eggs/x`, `app/pids/x`, `app/parts/x`, `app/downloads/x`, `app/lib64/x`, `app/sdist/x`, `app/wheels/x`, `app/cover/x`, `app/myapp/lib/helpers.py`, `app/spa/src/lib/utils.ts`, `app/myapp/frontend/dist/index.html`.
- [ ] **Step 2: Implement.** Prefix each bare directory pattern with `/`: `build/`, `dist/`, `downloads/`, `eggs/`, `lib/`, `lib64/`, `parts/`, `sdist/`, `var/`, `wheels/`, `cover/`, `instance/`, `target/`, `env/`, `logs`, `pids`, `coverage`, `out` and the second `dist`. One comment above the first: "Anchored to the project root: unanchored, these names would hide any app or SPA folder of the same name (app/lib/, src/lib/, frontend/dist/)." File patterns, `.env*`, `dev.env`, `prod.env`, `*.sqlite*`, `*.db`, `.venv`, `venv/`, `ENV/`, `node_modules/` and `nginx/ssl/` stay as they are.
- [ ] **Step 3: Verify.** Regenerate: none of the step-1 paths is ignored. These still are: `dev.env`, `prod.env`, `.env`, `.env.production`, `app/__pycache__/x.pyc`, `app/db.sqlite3`, `app/x.sqlite`, `app/admin/frontend/node_modules/x`, `nginx/ssl/key.pem`, `.venv/x`, `venv/x`, `env/x`, `dist/x`, `build/x`.

**Existing projects:** run `git status`; folders that reappear (such as `frontend/dist/` or a `lib/` folder) are checked for secrets, then committed if they belong to the project.

### Task 2.14: The console email backend prints the whole HTML body

**Files:** Modify `template/app/djast/utils/email_backends/console.py`, `template/app/djast/tests/test_email.py`, `docs/email.md` (Built-in Backends table).

- [ ] **Step 1: Write the failing test** `TestConsoleEmailBackend::test_send_message_prints_whole_html_body`: through the `console_backend` fixture, send an `EmailMessage` whose `html_body` is `"<p>" + "x" * 1500 + '<a href="http://localhost:3000/auth/verify-email?token=abc123">Verify</a></p>'`. The output contains `token=abc123` and not `(truncated)`.
- [ ] **Step 2: Run, expect FAIL** (the 500-character cap).
- [ ] **Step 3: Implement.** Keep the `[HTML body: N chars]` line, append `message.html_body`, delete the 500-character slice and the `... (truncated)` line. `test_send_message_with_html` still passes.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** The Console row: "Development only: prints each whole email, links and tokens included, to stdout".

**Existing projects:** none.

### Task 2.15: Email backends return True or raise

**Depends on:** 1.10, 2.14. **Files:** Modify `template/app/djast/utils/email_backends/smtp.py`, `template/app/djast/tasks.py`, `template/app/djast/utils/email.py` (docstrings), `template/app/djast/tests/test_email.py`, `template/app/djast/tests/test_taskiq.py` (`TestSendEmailTask`), `docs/email.md`, `proto/decisions.md`.

- [ ] **Step 1: Write the tests.**
  - `TestSMTPEmailBackendConfig::test_send_message_raises_on_error` replaces `test_send_message_returns_false_on_error`. Parametrized over the `FastMail.send_message` mock's `side_effect`: `aiosmtplib.SMTPServerDisconnected("Connection lost")`, `aiosmtplib.SMTPTimeoutError("Timed out")`, `fastapi_mail.errors.ConnectionErrors("bad login")`. Each is raised (`pytest.raises(type(exc))`), and `caplog` has a record from `djast.utils.email_backends.smtp` containing "Failed to send email to".
  - `TestSendEmailTask::test_backend_error_propagates`: `get_email_backend` patched to a backend whose `send_message` raises `SMTPServerDisconnected`; `await send_email_task(subject="T", to=["u@example.com"])` raises it. A guard for the `tasks.py` edit: it passes today.
- [ ] **Step 2: Run, expect FAIL** for all three parametrized cases (the first two return `False`; the third is not logged).
- [ ] **Step 3: Implement.** `smtp.py`: `except Exception: logger.exception("Failed to send email to %s", message.to); raise`; drop the exception tuple, `return False` and `import smtplib`. `send_message` returns `True` or raises. `tasks.py`: drop the duplicate `try`/`except` in the send task; the backend and taskiq's receiver both log with a traceback, and the exception still reaches the retry middleware.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** The `email.py` docstrings and `docs/email.md` (the `send_message` example and "Custom backends"): backends return `True` or raise; a custom backend must raise on failure so queued sends retry; `send_messages` stops at the first failure and raises it.
- [ ] **Step 6: DEC.** Email backends return `True` or raise on failure, never `False`: this changes the documented `BaseEmailBackend` contract. Accepted: a server that accepts the message and then drops the connection on `QUIT` can produce up to `TASKIQ_RETRY_MAX_ATTEMPTS` copies; a permanent 5xx still retries.

**Existing projects:** app code that checked `if not await send_email(...)` catches exceptions instead. Custom backends raise on failure.

### Task 2.16: Login returns its pooled connection before the password hash

**Depends on:** 1.11, 1.6. **Postgres.** **Files:** Modify `template/app/auth/utils/auth_backend.py` (`authenticate_user`), `template/app/auth/tests/test_views.py`, `docs/models.md` ("In FastAPI endpoints"), `proto/decisions.md`.

- [ ] **Step 1: Write the tests.**
  - `test_authenticate_user_holds_no_transaction_while_hashing`, parametrized as unknown user, wrong password and right password, with `db_session` and `schema`: create the user with `auth_backend.create_user(db_session, UserCreate(**payload))` (payload from `helpers.new_user_payload`) and commit. Monkeypatch `auth.utils.auth_backend.check_password` and `auth.models.check_password` with an async wrapper that appends `db_session.in_transaction()` and then awaits the real `auth.utils.hashers.check_password`. Call `authenticate_user`, expecting `UserDoesNotExist`, `InvalidCredentials` or success. The recorded list is not empty and all `False`.
  - `test_admin_login_refused_for_non_staff_keeps_no_refresh_token` (guard), with `real_session_client`: sign up, `POST /api/v1/admin/login/` with a valid login gives 403; `_live_refresh_tokens(factory, user_id) == 0` and the user's `last_login` read through `factory()` is `None`. The second transaction still rolls back.
- [ ] **Step 2: Run, expect FAIL** for the first (`[True]`); the guard passes.
- [ ] **Step 3: Implement.** In `authenticate_user`, `await session.commit()` right after the user lookup, before the branches that hash. Comment: return the pooled connection while the hash runs; `expire_on_commit=False` keeps `user` loaded. Docstring: "Commits the session after looking up the user. Call it with a session built with `expire_on_commit=False` and with nothing pending that you may want rolled back." The `last_login` update and the refresh-token insert run in a second transaction, which the request commits or rolls back as before.
- [ ] **Step 4: Run, expect PASS**; full suite both modes; the auth suite once on Postgres.
- [ ] **Step 5: Docs.** `docs/models.md`, after the exception paragraph in "In FastAPI endpoints": `authenticate_user` also commits mid-request, after its user lookup, so the pooled connection is returned before the password hash.
- [ ] **Step 6: DEC.** `authenticate_user` commits its lookup before the password hash: a second framework function that commits mid-request, beside DEC-012.

**Existing projects:** code that calls `authenticate_user` passes a session built with `expire_on_commit=False` (Djast's `async_session_factory` is), does not expect earlier pending writes to be rolled back afterwards, and does not call it inside `async with session.begin()`.

### Task 2.17: Docs: a view commits just before `.kiq()` when the task reads what it wrote

**Depends on:** 2.16. **Files:** Modify `docs/taskiq.md` ("Calling Tasks from Views"), `docs/models.md` ("In FastAPI endpoints"), `docs/conventions.md` (the `database.py` line and the session-management rule), `template/README.md.jinja` (the "Views never commit" rule), `proto/decisions.md`. Docs only.

- [ ] **Step 1: Docs.**
  - `docs/taskiq.md`, after the `.kiq()` example: a second example where a view creates a row, does `await session.commit()`, then `await fulfil_order.kiq(order.id)` as its last step. Pass ids, not ORM objects; the dependency's later commit does nothing; if the enqueue then fails, the row stays without its task, so work that must never be lost needs a retry or a periodic sweep.
  - `docs/models.md`, "In FastAPI endpoints", one text: "Views never commit, with two documented exceptions: a write that must survive an error response (`refresh_access_token` commits before it raises on token reuse, DEC-012), and a commit just before `.kiq()` when the task reads what the view wrote ([Taskiq](taskiq.md#calling-tasks-from-views)). Framework functions that commit mid-request: `refresh_access_token`, and `authenticate_user`, which commits its user lookup before the password hash."
  - `docs/conventions.md`, both lines: name the `.kiq()` exception next to the existing one.
  - `template/README.md.jinja`: "Views never commit or roll back, except in the two cases Conventions names (a write that must survive an error, and just before `.kiq()` of a task that reads what the view wrote)."
- [ ] **Step 2: Check.** `grep -rn "never commit" docs/ template/` finds no rule that contradicts the new text.
- [ ] **Step 3: DEC.** Amends DEC-010: a view commits just before `.kiq()` when the task reads what the view wrote. DEC-012's exception is unchanged.

**Existing projects:** review views that enqueue a task reading rows the view wrote, and add `await session.commit()` just before `.kiq()`.

### Task 2.18: The production worker gets 60 s to finish its tasks

**Depends on:** 1.13, 2.17. **Files:** Modify `template/docker-compose.prod.yml`, `template/docker-compose.dokploy.yml.jinja` (the `taskiq-worker` service in both), `docs/taskiq.md`, `proto/decisions.md`.

- [ ] **Step 1: Reproduce** in a scratch project (`copier copy --vcs-ref=HEAD`, never `/tmp/djast-dev`): `cp prod.env.example prod.env && cp prod.env.example .env`; `docker compose -f docker-compose.prod.yml config --format json | jq '.services["taskiq-worker"].stop_grace_period'` prints `null`, and the same for `docker-compose.dokploy.yml`.
- [ ] **Step 2: Implement.** `stop_grace_period: 60s` on `taskiq-worker` in both files, with a comment: on SIGTERM taskiq stops taking tasks and finishes the running ones; Docker's default 10 s would kill them; raise it for longer tasks. The dev compose is unchanged.
- [ ] **Step 3: Verify.** Both print `"1m0s"`. In the scratch project, a task that runs `await asyncio.sleep(30)`, then `docker compose -f docker-compose.prod.yml stop taskiq-worker`: the worker log shows the task finishing before the container exits.
- [ ] **Step 4: Docs.** `docs/taskiq.md`, a "Delivery guarantee" subsection: delivery is at-most-once; a task is lost if the worker is killed past the grace period, killed for memory or crashes; a retry waiting in the worker counts as running, so the grace period covers it; `retry_on_error` tasks may run twice, so make them idempotent; work that must never be lost gets a database row plus a periodic sweep. `RedisStreamBroker` is an opt-in: it needs `maxlen`, `unacknowledged_lock_timeout`, an `idle_timeout` above the longest task plus its retry wait, and a new `queue_name` (the old `taskiq` key is a list, so `XADD` fails with `WRONGTYPE`).
- [ ] **Step 5: DEC.** Keep `ListQueueBroker` (at-most-once) with a worker grace period; the stream broker is documented as an opt-in.

**Existing projects:** add `stop_grace_period: 60s` to `taskiq-worker` in both production compose files; raise it for tasks longer than 60 s.

### Task 2.19: Unexpected auth errors are logged

**Depends on:** 1.9, 2.15. **Files:** Modify `template/app/auth/views.py`, `template/app/auth/utils/auth_backend.py` (`create_user`), `template/app/auth/tests/test_log_hygiene.py`.

- [ ] **Step 1: Write the failing tests** (`auth_client`, `caplog`).
  - `test_unexpected_auth_errors_are_logged_with_a_traceback`, parametrized `signup-create_user`, `token-authenticate_user`, `refresh-refresh_access_token`: monkeypatch `auth_backend.<target>` with `AsyncMock(side_effect=RuntimeError("boom"))`; `POST /signup` (`new_user_payload`), `POST /token` (the login form) or `POST /refresh` (`Cookie: refresh_token=x`) answers 500 with the unchanged detail, and `caplog` has an ERROR record from `auth.views` whose `exc_info[0]` is `RuntimeError`.
  - `test_unsent_reset_email_is_logged`: sign up; patch `auth.utils.auth_backend.check_email_cooldown` (`AsyncMock`) and `djast.utils.email.send_template_email` (`side_effect=ConnectionError("smtp down")`). `POST /forgot-password` answers 200 with the usual message; there is an ERROR record from `auth.views` with `exc_info[0]` `ConnectionError`, and the user's email address is not in `caplog.text`.
  - `test_unsent_signup_verification_email_is_logged`: `settings.EMAIL_VERIFICATION = "optional"`, the same two patches; `POST /signup` answers 201, with an ERROR record from `auth.utils.auth_backend` (`ConnectionError`).
- [ ] **Step 2: Run, expect FAIL** (no record).
- [ ] **Step 3: Implement.** `views.py`: `logger = logging.getLogger(__name__)`; before each generic 500 in signup, login and refresh, `logger.exception("Unexpected error during signup.")` (`login.`, `token refresh.`). In `forgot_password`, split the `except` into `except auth_exceptions.EmailCooldown: pass` and `except Exception: logger.exception("Password reset email for user %s was not sent.", user.id)`; the answer is unchanged. `create_user` gets the same split with "Verification email for user %s was not sent.". Keep the `except` blocks (dropping them changes the 500 body and skips CORS). Log user ids, never email addresses (personal data). `smtp.py` is not touched, and no `except` turns into `return False`; the `except Exception` blocks also catch `SendTaskError`.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.

**Existing projects:** optional: port the logging lines in `views.py` and `auth_backend.py`.

### Task 2.20: The CSRF cookie uses `Path=/`

**Files:** Modify `template/app/djast/utils/csrf.py`, `template/app/auth/tests/test_views.py`, `docs/conventions.md` (the CSRF paragraph).

- [ ] **Step 1: Write the failing test** `test_csrf_cookie_reaches_a_protected_endpoint_outside_auth`: a throwaway FastAPI app, as in the `csrf_client` fixture, with `POST {APP_PREFIX}/auth/issue` (calls `set_csrf_cookie(response, "tok")`), `POST {APP_PREFIX}/my-endpoint` (`Depends(csrf_protect)`) and `POST {APP_PREFIX}/auth/clear` (calls `delete_csrf_cookie`). An httpx client on `https://test` keeps the cookie. After `issue`, `Set-Cookie` contains `Path=/;` and `my-endpoint` with `X-CSRF-Token: tok` answers 200; after `clear`, it answers 403 "CSRF token missing.".
- [ ] **Step 2: Run, expect FAIL** (403 "CSRF token missing." after `issue`).
- [ ] **Step 3: Implement.** `path="/"` in `set_csrf_cookie` and `delete_csrf_cookie`. Docstrings: the module docstring's example becomes "an endpoint your app adds that reads a cookie"; the `csrf_protect` example uses `/my-endpoint`.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `docs/conventions.md`, the CSRF sentence about which endpoints set the cookie becomes: "`set_csrf_cookie` and `csrf_protect` protect endpoints your app adds that authenticate with a cookie; the cookie path is `/`."

**Existing projects:** none.

### Task 2.21: `GET /auth/oauth/links` is rate limited

**Depends on:** 1.9. **Files:** Modify `template/app/auth/views.py` (`oauth_links`), `template/app/auth/tests/test_rate_limit.py`, `docs/security.md` (the rate-limit table).

- [ ] **Step 1: Write the failing test** `test_every_auth_route_has_a_rate_limit`, a plain function with no fixture, so it runs in both modes: `[r.path for r in auth.views.router.routes if f"{r.endpoint.__module__}.{r.endpoint.__name__}" not in djast.rate_limit.limiter._route_limits] == []`.
- [ ] **Step 2: Run, expect FAIL** (`["/oauth/links"]`).
- [ ] **Step 3: Implement.** `@limiter.limit(settings.AUTH_RATE_LIMIT_USER_ME)` and a first parameter `request: Request` on `oauth_links`, as on `read_users_me`.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `docs/security.md`, the rate-limit table: the "User info" row becomes "User info (`/users/me`, `/oauth/links`)".

**Existing projects:** optional: add the decorator and the `request` parameter to `oauth_links`.

### Task 2.22: `security.md` states the login lockout's trade-off

**Files:** Modify `docs/security.md` (Brute-Force Protection, Production Checklist), `docs/auth.md` (the brute-force paragraph). Docs only.

- [ ] **Step 1: Docs.** `docs/security.md`, Brute-Force Protection, a trade-off paragraph: the count is kept per login name (the address in email mode); anyone who knows a login name can lock that account, and keep it locked by repeating every `ACCOUNT_LOGIN_LOCKOUT_SECONDS`; admin accounts are included, because `/admin/login/` shares the counter; while locked, the correct password is refused too (429); a lower `ACCOUNT_LOGIN_MAX_ATTEMPTS` slows guessing but makes lockouts easier; `0` turns the lockout off and the rate limits still apply. `docs/auth.md`, the brute-force paragraph: one sentence pointing to it. Production Checklist, after the rate-limit item: "- [ ] `ACCOUNT_LOGIN_MAX_ATTEMPTS` and `ACCOUNT_LOGIN_LOCKOUT_SECONDS` suit your users: anyone who knows a login name can lock that account".

**Existing projects:** review `ACCOUNT_LOGIN_MAX_ATTEMPTS` and `ACCOUNT_LOGIN_LOCKOUT_SECONDS` against the trade-off.

### Task 2.23: A login no longer voids an email verification link

**Depends on:** 1.6. **Files:** Modify `template/app/auth/utils/tokens.py` (`_make_hash_value`), `template/app/auth/tests/test_tokens.py`, `template/app/auth/tests/test_verification.py`, `docs/auth.md` (verification tokens).

- [ ] **Step 1: Write the tests.**
  - `TestLoginInvalidation::test_login_does_not_invalidate_a_verification_token`: `make_token(user, email_address=addr)` while `user.last_login` is `None`, then set `user.last_login = datetime(2026, 1, 1, tzinfo=timezone.utc)`: `check_token(user, token, email_address=addr)` is `True`.
  - `TestLoginInvalidation::test_login_still_invalidates_a_reset_token`: `make_token(user)`, set `last_login`: `check_token(user, token)` is `False` (a guard).
  - `test_verification.py::test_verification_link_survives_a_login` (`auth_client`): `_signup(...)`, mint a verification token for the user's primary address, `POST /token` with the login form (200), then `POST /verify-email` with the token answers 200 "Email verified successfully." and the row is verified.
- [ ] **Step 2: Run, expect FAIL** for the first and third (400 "Invalid or expired verification token.").
- [ ] **Step 3: Implement.** In `_make_hash_value`, add the login timestamp only for reset tokens: `if email_address is None and user.last_login is not None:`. A verification token still hashes the user id, password hash, `is_active`, the address and its verified flag: it stays single-use and still dies on a password change or deactivation. Reset tokens hash exactly as before. Update the docstring.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `docs/auth.md`, verification tokens: the signed state is "password, address, verification status", and "a login does not invalidate a verification link".

**Existing projects:** port the one-line `tokens.py` change. A verification link minted after a login and before the update stops working once; the user asks for a new one.

### Task 2.24: Production lists the email link URLs and warns while they point at localhost

**Depends on:** 1.13. **Files:** Modify `template/app/djast/settings.py.jinja`, `template/prod.env.example.jinja`, `template/app/djast/tests/test_settings_guards.py`, `docs/security.md` (Production Checklist), `docs/production-deployment.md` (step 1, Environment Reference), `docs/auth.md` (the email link settings).

- [ ] **Step 1: Write the failing tests** (`caplog` at WARNING). Every value the check reads is passed explicitly, because `Settings` also reads the container's environment.
  - `test_production_warns_about_localhost_email_links`: `_settings(DEBUG=False, EMAIL_VERIFICATION_URL="http://localhost:3000/auth/verify-email", PASSWORD_RESET_URL="http://localhost:3000/auth/reset-password", OAUTH_GOOGLE_ENABLED=False, OAUTH_GITHUB_ENABLED=False)` gives `djast.settings` records naming both settings and none naming `OAUTH_`.
  - `test_production_warns_about_the_template_placeholder`: `PASSWORD_RESET_URL="https://yourdomain.com/auth/reset-password"`, `EMAIL_VERIFICATION_URL="https://app.real.test/v"`, providers off: a warning for `PASSWORD_RESET_URL` only.
  - `test_no_link_warning_in_debug_or_with_real_links`: `DEBUG=True` with the localhost URLs, and `DEBUG=False` with `https://app.real.test/...` links and providers off: no WARNING from `djast.settings`.
  - `test_oauth_redirects_are_checked_when_a_provider_is_on`: real email links, `OAUTH_GOOGLE_ENABLED=True`, `OAUTH_LOGIN_REDIRECT_URL="http://localhost:3000/auth/callback"`, `OAUTH_LINK_REDIRECT_URL="http://localhost:3000/settings/accounts"`: warnings naming both.
- [ ] **Step 2: Run, expect FAIL** (no records).
- [ ] **Step 3: Implement.** `settings.py.jinja`: `import logging`, `from urllib.parse import urlsplit`, `_LOCAL_LINK_HOSTS = frozenset({"localhost", "127.0.0.1", "yourdomain.com"})`; call `self._warn_about_local_links()` after `self._reject_template_secrets()`. With `DEBUG` off it logs one WARNING (logger `djast.settings`) for each of `EMAIL_VERIFICATION_URL` and `PASSWORD_RESET_URL`, and for both OAuth redirect URLs when a provider is enabled, whose `urlsplit(...).hostname` is in that set. A warning, not a refusal: an API-only deploy may never send links. No `{{` or `{%` in the new code (a `.jinja` file). `prod.env.example.jinja`: move the two commented link URLs out of their current block into a new section after Email (SMTP): "Frontend pages the auth emails link to -- REQUIRED once the app sends email (forgot-password is always on)", still commented with `yourdomain.com`, saying that unset means localhost plus a startup warning.
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** Production Checklist: the email link URLs point at your frontend. `production-deployment.md`: step 1's list and the Environment Reference table add `EMAIL_VERIFICATION_URL` and `PASSWORD_RESET_URL` (required once the app sends email). `auth.md`, at the link settings: one sentence on the startup warning.

**Existing projects:** set `EMAIL_VERIFICATION_URL` and `PASSWORD_RESET_URL` in `prod.env` to your frontend's pages, and the OAuth redirect URLs if OAuth is on. Optional: port the settings check.

### Task 2.25: Index `RefreshToken.user_id`; drop six unused auth indexes

**Postgres.** **Files:** Modify `template/app/auth/models.py`, `template/app/auth/tests/test_models.py`.

- [ ] **Step 1: Write the failing test** `test_auth_table_indexes_match_their_queries`, with `indexed(m) = {tuple(c.name for c in ix.columns) for ix in m.__table__.indexes}`: `("user_id",)` is in `indexed(RefreshToken)`; `("issued_at",)`, `("used_at",)`, `("revoked_at",)` and `("replaced_by_key",)` are not; `("primary",)` is not in `indexed(EmailAddress)`; `("provider",)` is not in `indexed(OAuthAccount)`; `("key",)` and `("expires_at",)` are still in `indexed(RefreshToken)`.
- [ ] **Step 2: Run, expect FAIL** on `user_id`.
- [ ] **Step 3: Implement.** `index=True` on `RefreshToken.user_id`; remove it from `RefreshToken.issued_at`, `used_at`, `revoked_at`, `replaced_by_key`, from `EmailAddress.primary` and from `OAuthAccount.provider`. Keep `key` and `expires_at` (the expired-token cleanup filters on it). No query in `template/app` filters on a dropped column alone: re-check with a grep before committing.
- [ ] **Step 4: Run, expect PASS**; full suite both modes and once on Postgres. In the dev instance, `makemigrations` emits one `create_index` and six `drop_index`; `migrate` and `alembic check` then pass.

**Existing projects:** port the index changes, then run `makemigrations` and `migrate`. On a large `auth_refresh_token` table a plain `CREATE INDEX` blocks writes while it builds: run it in a quiet window, or wrap the generated `op.create_index` in `with op.get_context().autocommit_block():` with `postgresql_concurrently=True`.

### Task 2.26: `GRANIAN_WORKERS` sets the app's worker count

**Depends on:** 1.12, 1.13. **Files:** Modify `template/app/Dockerfile` (`CMD`), `template/prod.env.example.jinja`, `docs/production-deployment.md` (Granian, Scaling, Differences from Development).

- [ ] **Step 1: Reproduce.** `docker build -t djast-workers template/app`; `timeout 20 docker run --rm --network none -e SECRET_KEY=probe-not-a-template-key -e GRANIAN_WORKERS=3 djast-workers` logs no `Spawning worker-3`.
- [ ] **Step 2: Implement.** `ENV GRANIAN_WORKERS=2` above `CMD`; drop `--workers 2` from `CMD` (keep `--interface`, `--host`, `--port`, `--loop uvloop`). Comment: override it in `prod.env`; any `GRANIAN_*` variable works unless the command line sets that flag. Respawn stays off: Granian 2.8.10 resets its respawn count on every respawn, so a worker that fails at startup would respawn forever. `prod.env.example.jinja`, a commented "App server (Granian)" block after the app settings: `# GRANIAN_WORKERS=2`.
- [ ] **Step 3: Verify.** Rebuild: with `GRANIAN_WORKERS=3` the log shows `Spawning worker-3`; without it, `Spawning worker-2` and no `worker-3`. Guard: with `GRANIAN_RESPAWN_FAILED_WORKERS=1`, take worker-1's pid from its `Spawning worker-1 with pid` line and `docker exec <c> kill -9 <pid>` (the slim image has no `ps`): the log shows `Respawning worker-1` and the container keeps running. Full suite both modes.
- [ ] **Step 4: Docs.** `production-deployment.md`, Granian: the new `CMD`; set `GRANIAN_WORKERS` in `prod.env` (Dokploy: the Environment tab), about one per core; each worker adds its own database pool and memory, so raise the app's 512M limit with it. Crash recovery and recycling exist but are off: `GRANIAN_RESPAWN_FAILED_WORKERS` (with the startup-loop caveat), `GRANIAN_WORKERS_MAX_RSS` and `GRANIAN_WORKERS_LIFETIME` (recycling can reset connections in flight). Scaling and Differences from Development name `GRANIAN_WORKERS` instead of `--workers 2`. The dev compose's commented Granian command now starts 2 workers, the image default.

**Existing projects:** none required. Optionally set `GRANIAN_WORKERS` in `prod.env` or Dokploy's Environment tab.

### Task 2.27: The app image drops the build toolchain and installs from `constraints.txt`

**Depends on:** 2.26, 1.2, 1.1. **Postgres.** **Files:** Modify `template/app/Dockerfile`, `template/app/requirements.txt`, `docs/conventions.md` (a "Dependencies" subsection at the end of Development Workflow), `template/README.md.jinja` (the project tree), `AGENTS.md` (the Release bullet, outside the proto blocks), `proto/decisions.md`; create `template/app/constraints.txt` and `template/app/djast/tests/test_constraints.py`.

- [ ] **Step 1: Write the failing test** `test_installed_packages_match_constraints`: `ROOT_DIR / "constraints.txt"` exists; for every `name==version` line (blank and comment lines skipped), `importlib.metadata.version(name) == version`, and a missing package counts as a mismatch. The failure message names each mismatch and says to rebuild the image (`docker compose up --build`).
- [ ] **Step 2: Run, expect FAIL** (no file). Record the image before the change: `docker run --rm --network none --user root <img> sh -c 'for t in gcc cc make; do command -v $t; done; test -d /root/.cache/pip && echo cache'` prints `/usr/bin/gcc`, `/usr/bin/cc`, `/usr/bin/make`, `cache`; note `docker image inspect -f '{{.Size}}' <img>`.
- [ ] **Step 3: Implement.**
  - `Dockerfile`: delete the `apt-get` step and the unpinned `pip install --upgrade pip` (pip comes from `python:3.12-slim`). `COPY ./requirements.txt ./constraints.txt ${APP_HOME}/` and `RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt`. `ENV PYTHONUNBUFFERED=1`.
  - `requirements.txt`: `starlette>=0.48.0,<2.0.0`, and a top comment pointing at `constraints.txt` and the docs. The `taskiq`, `taskiq-redis` and `redis` pins stay.
  - `constraints.txt`: pure `pip freeze` output, no header (a header would not survive a refresh). Make it with an empty file: `docker build --no-cache -t djast-freeze template/app`, then `docker run --rm --network none djast-freeze pip freeze > template/app/constraints.txt`.
- [ ] **Step 4: Verify.** `make dev`, rebuild: the test passes both modes; the full suite passes both modes with the same counts as before, and once on Postgres. On a fresh `--no-cache` build, `pip freeze | diff - template/app/constraints.txt` exits 0. The step-2 toolchain check prints nothing; the image is under 450 MB. `docker run --rm --network none -e SECRET_KEY=probe-not-a-template-key <img> python -c 'import main, asyncpg, uvloop, taskiq, gitignore_parser'` exits 0.
- [ ] **Step 5: Docs.** `conventions.md`, "Dependencies": to add a package, edit `requirements.txt`, rebuild, test, then `docker compose exec -T app pip freeze > app/constraints.txt` and commit both. To upgrade, or after a `copier update` conflict in the file: empty it, rebuild with `--no-cache`, test, freeze. The image has no compiler: if pip cannot build a package that has no wheel, add `RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*` before the pip line. `README.md.jinja`: the tree lists `constraints.txt`. `AGENTS.md`, the Release bullet: refresh `constraints.txt` this way in the release PR, before tagging.
- [ ] **Step 6: DEC.** Generated projects install from `app/constraints.txt`, frozen from each release's tested image; maintainers refresh it in the release PR before tagging.

**Existing projects:** rebuild after updating. A package the project added that needs a newer version than a pin gives `ResolutionImpossible`: raise that pin or do the documented refresh, test, and commit `constraints.txt`. A package that fails to build (`gcc: not found`) needs the documented apt line.

### Task 2.28: `DB_POOL_SIZE` and `DB_MAX_OVERFLOW` size the connection pool

**Depends on:** 2.26. **Files:** Modify `template/app/djast/settings.py.jinja` (`DATABASES["default"]`), `template/dev.env.example.jinja`, `template/prod.env.example.jinja`, `template/app/djast/tests/test_database.py`, `docs/production-deployment.md` (end of Scaling), `docs/security.md` (Database Security, Configuration Reference), `docs/models.md` (the database env block).

- [ ] **Step 1: Write the failing test** `test_pool_settings_come_from_the_environment`, in the subprocess pattern of `test_rate_limit_fallback.py` (`sys.executable`, `cwd` the app dir, `env={**os.environ, ...}`), running `from djast.settings import settings; d = settings.DATABASES["default"]; print(d["POOL_SIZE"], d["MAX_OVERFLOW"])`. With `DB_POOL_SIZE=7`, `DB_MAX_OVERFLOW=3`: exit 0 and `["7", "3"]`. With both `""`: `["20", "10"]`.
- [ ] **Step 2: Run, expect FAIL** (`KeyError: 'POOL_SIZE'`, exit 1).
- [ ] **Step 3: Implement.** `"POOL_SIZE": int(os.getenv("DB_POOL_SIZE") or 20)` and `"MAX_OVERFLOW": int(os.getenv("DB_MAX_OVERFLOW") or 10)`. An empty value falls back to the default; a non-number stops the app at import on the line that names it. `engine.py` and `alembic_env.py` stay as they are. `dev.env.example.jinja`, in the DB block: `DB_POOL_SIZE=20`, `DB_MAX_OVERFLOW=10`. `prod.env.example.jinja`, after `DB_PASSWORD`: `DB_POOL_SIZE=10`, `DB_MAX_OVERFLOW=10`, with the comment "(2 Granian workers + 2 TaskIQ processes) x (10 + 10) = 80, under PostgreSQL's 97 usable connections; re-size when you scale".
- [ ] **Step 4: Run, expect PASS**; full suite both modes.
- [ ] **Step 5: Docs.** `production-deployment.md`, a "Database connections" paragraph at the end of Scaling: `(app replicas x GRANIAN_WORKERS + TaskIQ containers x TaskIQ processes) x (DB_POOL_SIZE + DB_MAX_OVERFLOW)` must stay under Postgres `max_connections` minus 3; with `--scale app=4`, 10 processes x 20 = 200, so set 5 + 3 or raise `max_connections`. `security.md`: Database Security names the two settings, and the Configuration Reference table gets a row for each. `models.md`: both keys in the database env block.

**Existing projects:** optional. Existing `prod.env` files keep 20 + 10. If tasks use the database or the app is scaled, add both keys to `prod.env` (Dokploy: the Environment tab), sized with the formula.

### Task 2.29: The quick start runs the first migrations

**Depends on:** 1.13, 1.1. **Files:** Modify `template/README.md.jinja` (Quick Start, Migrations), `README.md` (Quick Start, CLI), `docs/quickstart.md` (step 1's folder-reuse note). Docs only.

- [ ] **Step 1: Reproduce** in scratch projects with their own folders (never `make dev`; stop the shared instance first, both use port 8001): `copier copy --vcs-ref=HEAD /home/greg/Projects/Djast /tmp/firstrun/fresh-django --defaults --trust`, and `/tmp/firstrun/fresh-email` with `--data auth_user_model=email`. After `docker compose up --build`, `POST /api/v1/auth/signup` answers 500 (the table `auth_user` does not exist).
- [ ] **Step 2: Docs.**
  - `template/README.md.jinja`, Quick Start: after the `up` block, a "second terminal" block: `docker compose exec app python manage.py makemigrations "initial"` (labelled: new project only, once; it also creates Djast's auth tables; set `AUTH_USER_MODEL_TYPE` in `dev.env` first, it is final), then `... migrate` and `... createsuperuser`. The "API/Admin available" comments move below it. One line: a teammate on a clone runs only `migrate`, because the migrations are committed. Migrations: the first `makemigrations` creates `migrations/` and `alembic.ini`; commit them; the production compose runs `migrate` as a one-shot service before the app starts, and a deploy fails when `migrations/` is not committed.
  - `README.md`, Quick Start: drop "ready to run" and add the same three commands after `docker compose up --build`. CLI: "All commands run inside the app container", each prefixed with `docker compose exec app`.
  - `README.md` and `docs/quickstart.md`: the "Reusing a folder name" note moves above the `up` block it refers to, as in the generated README.
- [ ] **Step 3: Verify.** Run the new block verbatim in both scratch projects: signup answers 201 and `/admin/` login works with the `createsuperuser` account. Commit one scratch project with git, clone it into `/tmp/firstrun/clone` with its own `dev.env`, run `up` and `migrate` only: signup answers 201. `docker compose down -v` in every scratch folder.

**Existing projects:** none.

### Task 2.30: The README's boolean example stays editable in the admin

**Depends on:** 2.1, 2.29. **Files:** Modify `README.md` (Models). Docs only.

- [ ] **Step 1: Reproduce** with a throwaway probe in the app container (not committed), on `sqlite+aiosqlite:///:memory:`: with the README's `server_default="false"`, `create(name="Laptop")` reads `is_active` as `True`, and `filter(is_active=False)` finds nothing.
- [ ] **Step 2: Docs.** `from sqlalchemy import String, false`; `is_active: Mapped[bool] = mapped_column(default=False, server_default=false(), nullable=False)`. `default=False` keeps the field editable in the admin (Task 2.1).
- [ ] **Step 3: Verify.** The probe reads `is_active` as `False` and `filter(is_active=False)` returns 1 row; registered in the admin, the schema marks `is_active` editable.

**Existing projects:** a project that copied the example changes it the same way. No migration: Postgres already stores `false`.

### Task 2.31: The SPA guide builds into a committed `build_output/`

**Files:** Modify `docs/building_an_spa.md` (§1, §2 hook, the SPA lines of §3, §6, Reference), `template/app/.dockerignore`.

- [ ] **Step 1: Docs.** §1: the Vite config gets `build: { outDir: "build_output" }`; build into `myapp/frontend/build_output/` and commit it: the image has no Node build step, so a git-based deploy ships only what git tracks, and `dist` is often ignored. Check with `git check-ignore -v myapp/frontend/build_output/index.html`. §2 hook: `build_output`, and `logger.warning("myapp: %s not found, SPA not mounted", build_dir)` before the early return. §3: the SPA mount lines use `build_output`. §6: delete the nginx example; the shipped nginx passes the app's SPA paths to the app, so `SPAStaticFiles` serves them in production too. Reference: "built bundle in `build_output/`".
- [ ] **Step 2: `.dockerignore`.** `admin/frontend/node_modules/` and `admin/frontend/.vite/` become `**/node_modules/` and `**/.vite/`, with the comment updated to cover every app's frontend. The migrations comment above them says that without `migrations/` and `alembic.ini` the container's `migrate` exits 1 (Task 1.13), instead of "makes migrate a no-op".
- [ ] **Step 3: Verify.** In a scratch project with `git init`: `git check-ignore -v app/myapp/frontend/build_output/index.html` prints nothing. With dummy `app/myapp/frontend/node_modules/x` and `.vite/y`, a throwaway Dockerfile (`COPY . /ctx`, `RUN find /ctx -name node_modules -o -name .vite`) lists neither, and `admin/frontend/build_output` is still in the context. In your own instance, the hook from the guide logs "myapp: ... not found, SPA not mounted" once without a bundle; with one, `GET /myapp/` and `GET /myapp/some/route` return its `index.html`. Full suite both modes.

**Existing projects:** an app whose SPA builds to `dist/` switches `outDir` to `build_output`, commits it and updates `setup_app`. In `app/.dockerignore`, replace the two `admin/frontend/` lines with `**/node_modules/` and `**/.vite/`.

## Release notes for v0.2.0 (this plan's part)

- Run `makemigrations` and `migrate` once after updating: Tasks 2.8 (constraint names) and 2.25 (auth indexes) change the schema.
- Apps that keep models in `<app>/models/<file>.py` get `<app>_` table names (2.11): keep an old `models_<x>` table with `__tablename__`.
- Rebuild the app image: it installs from `app/constraints.txt` and has no compiler (2.27).
- Set `EMAIL_VERIFICATION_URL` and `PASSWORD_RESET_URL` in `prod.env` (2.24).
- In the admin, an empty field in a nullable column saves `NULL`, not `""` (2.6).
- Email backends raise on failure instead of returning `False`; custom backends follow (2.15).
- `authenticate_user` commits after its user lookup (2.16).
- Add `stop_grace_period: 60s` to `taskiq-worker` in both production compose files if you port by hand (2.18).
- Commit `migrations/` and `alembic.ini` before deploying: production runs `migrate` itself (1.13).
- Set `GRANIAN_WORKERS`, `DB_POOL_SIZE` and `DB_MAX_OVERFLOW` in `prod.env` if you tuned them.
- OAuth frontend pages read `?error=` (1.9).
- Stage 3 (ddd96bf):
  - nginx sends `X-Forwarded-For $remote_addr`. Behind a CDN or load balancer, configure nginx's `real_ip` first (`docs/production-deployment.md`, "Proxy Headers").
  - nginx serves `/media/` with `Content-Security-Policy: sandbox`, and `/static/` and `/media/` repeat the security headers: show uploaded videos inside a page, and frame no file from those folders (DEC-046).
  - Production Redis uses `noeviction`: a full Redis answers writes with an error. Watch its memory (DEC-040).
  - `/token` and `/admin/login/` refuse cross-site browser posts unless the `Origin` is in `CORS_ALLOW_ORIGINS` (DEC-041).
  - With `ALLOW_SIGNUP=false`, social login creates no new account; the frontend gets `?error=signup_disabled` (DEC-042).
  - A password reset goes only to the account's current address, and reset links sent before the upgrade stop working once (DEC-043). A completed reset removes the user's linked providers (DEC-044).
  - In the admin, only superusers change records; other staff change only their own user record. Give `is_superuser` to anyone who manages records (DEC-045).
- Projects generated from `v0.1.0` have no `.copier-answers.yml`, so `copier update` cannot update them: generate a fresh `v0.2.0` project and copy the changes over.
