# Decisions Log — Djast

Protocol: `AGENTS.md` → "Decisions protocol" (`DEC-###` numbering, freeze rules, entry format, rotation). Newest entry first, under the `---`.

---

## DEC-050 — OAuth auto-links an existing account only when both sides verify the address (2026-12-13)
**Status:** standing; amends DEC-017
**Decision:** A social login joins an existing account when `OAUTH_AUTO_LINK_VERIFIED_EMAIL` is on (default), the provider is authoritative for the address, the provider reports it verified, the account has that exact address marked verified, the account is active, and it has no other identity on that provider. Every other case keeps `account_exists`; the manual link flow remains. Auto-linking always requires the local verification, even when `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false`.
**Why:** The owner wants the expectation most users have without reopening the pre-hijacking route (OIDC Core §5.7; Sudhodanan & Paverd, USENIX Security 2022). The conditions are the ones DEC-013 used. A password reset still removes linked providers (DEC-044), so recovery exists. What would change our mind: a real account-takeover report through a provider we treat as authoritative.
**Alternatives considered:** Keep manual-only (DEC-017): safe but surprising; the user logs in and clicks Link. Auto-link on a bare email match: unsafe. Default off: no behavior change, but most projects never get the expected behavior.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-049 — A failed verification resend answers 503 (2026-12-13)
**Status:** standing
**Decision:** `/auth/resend-verification` keeps its 429 answer for the email cooldown. Any other send failure is logged with the user id and the exception type, then answered with 503 and `Could not send the verification email. Try again later.`
**Why:** An unhandled 500 is produced outside `CORSMiddleware`, so the browser sees a network error and cannot read the message. A 503 is a handled service failure that carries the CORS headers.
**Alternatives considered:** A handled 500 (less precise); a 202 answer that pretends the mail was queued (false when the direct backend raised).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-048 — Email failures are logged by type and frames, never by exception text (2026-12-13)
**Status:** standing
**Decision:** `djast.utils.logging.log_exception` logs an error message, the exception's type name and its traceback frames. The SMTP backend, signup-verification and password-reset failure paths use it. The exception's own text never enters those log lines, so neither the recipient argument nor an SMTP server's quoted address reaches the log.
**Why:** An SMTP server can quote the recipient address in its error text, and the previous `logger.exception` also logged the `to` argument. The caller logs the user id instead. What would change our mind: a logging filter that reliably redacts a provider-specific message without losing the useful frames.
**Alternatives considered:** Log only "Failed to send email" with no type or frames (less diagnosable); log a hash of the recipient (still correlatable); keep the recipient and rely on log access control (the log travels further than the address should).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-047 — Round-3 stage 3 ships without a published advisory (2026-12-13)
**Status:** standing
**Decision:** The stage-3 changes (DEC-040 to DEC-046) merged into `master` on 2026-12-13 as ddd96bf through a draft GitHub security advisory. The owner closed the advisory without publishing it. The changes ship in `v0.2.0`, whose release notes list what a project must act on.
**Why:** The owner, 2026-12-13: the only project known to run Djast is the owner's own.
**Alternatives considered:** Publish the advisory, which tells users nobody knows about to upgrade.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-046 — `/media/` is served with a strict `Content-Security-Policy: sandbox` (2026-12-13)
**Status:** standing
**Decision:** Both nginx configs serve `/media/` with `Content-Security-Policy: sandbox` and no `allow-*` token, and repeat the server's four security headers in `/static/` and `/media/`. Files there run no scripts and get an opaque origin. Uploaded videos are shown inside a page: Chrome does not play a video opened at its own `/media/` address (checked 2026-12-13), and `docs/production-deployment.md` says so.
**Why:** Uploads are untrusted content on the app's own domain. The owner chose the strict header on 2026-12-13, after a Chrome check of both options.
**Alternatives considered:** `sandbox allow-same-origin`: a directly opened video plays, but the page keeps the app's origin, so the browser sends the app's cookies with its requests. `Content-Disposition: attachment`: every file downloads instead of showing.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-045 — In the admin, only superusers change records; staff change only their own user record (2026-12-13)
**Status:** standing
**Decision:** Every admin write route checks the writer. A superuser changes every record and sets passwords. A staff user who is not a superuser views every record and may only update their own `User` record, without changing its `is_staff`, `is_superuser` or `is_active`; anything else answers 403 "Superuser access required.". `/admin/schema/` returns `can_write`, and the frontend hides Add, Delete, Save and the password action when it is false. `docs/admin.md` says a field a project adds to `User` is an ordinary field.
**Why:** The owner chose this simple form on 2026-12-12: no per-model permissions yet. Django developers read `is_staff` as "may sign in to the admin", not as full control of every account.
**Alternatives considered:** A per-model setting that lets staff write app models; an allowlist of fields staff may change on their own record (the docs ask projects to keep rights fields off `User` instead); a warning in the docs only.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-044 — A completed password reset removes every linked provider; amends DEC-019 (2026-12-13)
**Status:** standing
**Decision:** `reset_password` deletes the user's `OAuthAccount` rows in the same transaction as the new password, after it revokes the sessions. The user links providers again. The reset mail shows the username, so a user who only ever signed in with a provider learns it.
**Why:** DEC-018 treats a password reset as the way the real owner takes an account back. After it, the account signs in only with the password the owner just chose. The owner chose this on 2026-12-11.
**Alternatives considered:** Keep the links and revoke only the sessions.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-043 — Password reset goes only to the account's current address; amends DEC-014 (2026-12-13)
**Status:** standing
**Decision:** `forgot-password` mails a link only when the address asked for is the user's current `email` (normalised). The reset token includes that address, so changing it voids every outstanding link, as Django's token does. A completed reset marks verified the `EmailAddress` row of the current address. Reset links sent before the upgrade stop working once.
**Why:** `User.email` and the `EmailAddress` rows can differ (the admin edits `User.email` only), and a reset link must prove control of the address the account uses now.
**Alternatives considered:** Keep `User.email` and the `EmailAddress` rows in step on every write: a larger change, left for later.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-042 — Social login follows `ALLOW_SIGNUP` (2026-12-13)
**Status:** standing
**Decision:** With `ALLOW_SIGNUP=false`, the OAuth callback creates no new account; it sends the browser to the frontend with the error code `signup_disabled`. An identity that is already linked still signs in, and a signed-in user can still link a provider. One flag covers both kinds of signup.
**Why:** `docs/auth.md` promises that `ALLOW_SIGNUP=false` disables signup entirely, and social login is a signup path. The owner chose one flag on 2026-12-12.
**Alternatives considered:** A separate setting for social signup.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-041 — The login endpoints refuse cross-site browser posts (2026-12-13)
**Status:** standing
**Decision:** `reject_cross_site` (`djast/utils/csrf.py`) runs on `POST /auth/token` and `POST /admin/login/`. It answers 403 "Cross-site request refused." when `Sec-Fetch-Site` is `cross-site` and the `Origin` is not in `CORS_ALLOW_ORIGINS` (exact match; `*` exempts nobody). A request without the header passes.
**Why:** A login sets the refresh cookie, so it should start only from the app's own pages or an origin the project lists, as DEC-020 already requires for OAuth. Fetch Metadata needs no token and no frontend change.
**Alternatives considered:** A CSRF token on the login form, which needs a cookie before login and a frontend change; JSON-only login, which breaks form clients.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-040 — Production Redis refuses writes when full (2026-12-13)
**Status:** standing
**Decision:** Both production compose files start Redis with `--maxmemory-policy noeviction` instead of `allkeys-lru`; the memory limit and AOF stay. At the limit, Redis answers writes with an error instead of deleting keys.
**Why:** One Redis instance holds the token blacklist, lockout counters, OAuth state, rate-limit counters and the task queue. None of it is a cache, so an error in the logs is better than a key that silently disappears.
**Alternatives considered:** A `volatile-*` policy: every auth key has a TTL and the queue has none, so it would delete the auth keys first. A second Redis for caches: not needed until a project adds one.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-039 — Stacked PRs merge bottom-up into `master`; merged branches are deleted (2026-12-13)
**Status:** standing
**Decision:** The stage-2 PRs open as a stack, each based on the branch below it. They merge one at a time from the bottom, each straight into `master`. The GitHub repository deletes a head branch when its PR merges (turned on 2026-12-13), so GitHub re-points the next PR at `master`.
**Why:** In stage 1, PRs #44-#55 merged into the branch below them, so they reached `master` only through the last merge. Merging bottom-up puts every PR on `master` itself, and each PR's diff stays its own task.
**Alternatives considered:** Merge each PR into the branch below, then the bottom one into `master` (stage 1's way); one combined PR (loses the per-task review).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-038 — Generated projects install pinned versions from `constraints.txt` (2026-12-12)
**Status:** standing
**Decision:** The app image installs `pip install -r requirements.txt -c constraints.txt`. `app/requirements.txt` keeps the supported ranges; `app/constraints.txt` is the plain `pip freeze` of the image the release was tested on. Maintainers refresh it in the release PR, before tagging: empty it, build with `--no-cache`, run the suite in both modes, freeze. The image drops the compiler and the unpinned pip upgrade. `docs/conventions.md` ("Dependencies") tells projects how to add, upgrade and freeze; a test fails when the installed versions differ from the file.
**Why:** With ranges alone, two builds of the same commit could install different versions, so a project could run versions no release was tested with. Every pinned package ships a wheel or is pure Python, so the compiler only made the image larger (858 MB before, 375 MB after).
**Alternatives considered:** Exact pins in `requirements.txt` (loses the supported ranges and makes upgrades manual); a lock tool such as pip-tools or uv (a new dependency and workflow for one file `pip freeze` already produces).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-037 — Keep the list broker (at-most-once); the production worker gets 60 s to stop (2026-12-13)
**Status:** standing
**Decision:** Djast keeps taskiq-redis's `ListQueueBroker`, which delivers each task at most once. The `taskiq-worker` service in `docker-compose.prod.yml` and `docker-compose.dokploy.yml` gets `stop_grace_period: 60s`, so a stop or redeploy lets running tasks, and retries waiting in the worker, finish. `docs/taskiq.md` states the guarantee and documents `RedisStreamBroker` as an opt-in with the settings it needs. The dev compose file is unchanged.
**Why:** On `SIGTERM` taskiq stops taking tasks and finishes the running ones, but Docker kills the container after 10 s by default, so every redeploy could drop tasks mid-run (checked in a scratch project: a 30 s task finished with the grace period and was killed at 10 s without it). The stream broker redelivers lost tasks but runs a task twice when its idle timeout is shorter than the task plus its retry wait, needs a capped stream, and cannot reuse the existing queue key; that is a choice a project makes knowingly, not a default.
**Alternatives considered:** Switch the default to `RedisStreamBroker` (at-least-once, with the tuning and duplicate-run risks above); a longer default grace period (slows every redeploy for projects with short tasks).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-036 — A view commits just before `.kiq()` when the task reads what it wrote (2026-12-13)
**Status:** standing
**Decision:** Amends DEC-010's "views never commit": a view that enqueues a task which reads rows the view wrote calls `await session.commit()` just before `.kiq()`, as its last step, and passes ids, not ORM objects. It is the second documented exception, beside a write that must survive an error response (DEC-012, unchanged). `docs/taskiq.md`, `docs/models.md`, `docs/conventions.md` and the generated README say so. No code change.
**Why:** `get_async_session` commits only when the view returns, so a worker can pick up the task before the commit and miss the row. Committing first closes that window; the dependency's later commit then has nothing to do. The cost, stated in the docs: if the enqueue fails after the commit, the row stays without its task, so work that must never be lost needs a retry or a periodic sweep.
**Alternatives considered:** Enqueue from a post-commit hook in the session dependency (new framework machinery for one pattern); a transactional outbox table (right for must-not-lose work, too heavy as the default).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-035 — `authenticate_user` commits its user lookup before the password hash (2026-12-13)
**Status:** standing
**Decision:** `authenticate_user` calls `session.commit()` right after it looks up the user, before any password hash runs. The `last_login` update and the refresh-token insert run in a second transaction, which the request commits or rolls back as before. It is the second framework function that commits mid-request, beside `refresh_access_token` (DEC-012); endpoints still never commit (DEC-010).
**Why:** Without the commit the request holds its pooled database connection, inside an open transaction, for the whole password hash. Committing first returns the connection to the pool while the hash runs. `expire_on_commit=False` on Djast's session factory keeps the loaded user usable after the commit.
**Alternatives considered:** Hash outside any session by restructuring the login views (larger change, every caller of `authenticate_user` must follow); a separate short-lived session for the lookup (two sessions per login, and the later writes need the user in the request's session).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-034 — Email backends return `True` or raise, never `False` (2026-12-13)
**Status:** standing
**Decision:** `BaseEmailBackend.send_message` returns `True` or raises on failure. The SMTP backend logs every failure with its traceback and raises it; the send task no longer wraps the call; the default `send_messages` stops at the first failure and raises it. Custom backends in generated projects must raise on failure.
**Why:** A backend that returned `False` on a dropped connection or a timeout made a queued email look sent: taskiq retries only when the task raises, so the email was lost without a retry. Sent directly, the caller got a `False` that is easy to ignore. Raising lets the retry middleware act and makes a direct-send failure visible. Accepted costs: a server that accepts the message and then drops the connection on `QUIT` can produce up to `TASKIQ_RETRY_MAX_ATTEMPTS` copies, and a permanent 5xx still retries.
**Alternatives considered:** Keep `False` and have the task raise on it (two contracts to explain, and direct sends still fail silently); retry only some error types (guesswork about which SMTP errors are transient).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-033 — `makemigrations` refuses a partial model set; models packages take the app prefix (2026-12-12)
**Status:** standing
**Decision:** `import_app_models()` imports `<app>.models` for every app that has `models.py` or a `models/` package, and raises `ImportError("Cannot import <app>.models: ...")` if one fails. `makemigrations` calls it before anything else, the shell uses it, and the `migrations/env.py` template calls it, so `migrate` stops too in projects created from now on. A class in `<app>/models/<file>.py` gets the table `<app>_<model>`.
**Why:** The old loader printed a warning and carried on, so a broken import produced a migration that dropped that app's tables. It also skipped `models/` packages, and a class in one got the prefix `models_`. Stopping is the safe default: a migration built from part of the models is wrong in a way that is easy to miss.
**Alternatives considered:** Keep the warning (silent data loss risk in the next migration); a flag to skip broken apps (no use case).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-032 — `Manager.get()` adds `LIMIT 1` and is for unique lookups (2026-12-12)
**Status:** standing
**Decision:** `Manager.get(**kwargs)` sends `LIMIT 1` and is documented for lookups on a unique column or a combination the database keeps unique. With several matches it returns one of them, which one is undefined. `get_or_create` and `update_or_create` inherit this. A strict `get()` that raises on several matches is not added now.
**Why:** Without a limit, a non-unique filter made `get()` fetch every matching row to return the first, and the contract was unstated. A strict variant (Django's `MultipleObjectsReturned`) would start raising in app code that calls `get()` with a filter that is not unique; it can be added later on its own.
**Alternatives considered:** Raise on several matches now (breaks existing callers on non-unique filters); leave `get()` unlimited and only document it (keeps fetching every match).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-031 — `Base.metadata` names unnamed constraints the way PostgreSQL does (2026-12-12)
**Status:** standing
**Decision:** `Base` carries a `MetaData` naming convention for `ix`, `uq`, `fk` and `pk` that reproduces PostgreSQL's default names (`ix_<column label>`, `<table>_<column>_key`, `<table>_<column>_fkey`, `<table>_pkey`). There is no `ck` key.
**Why:** Without names, a migration cannot add a unique constraint on SQLite (batch mode needs a name) and a downgrade cannot drop an unnamed constraint. PostgreSQL's own names mean a database migrated before the change sees no operations (checked: `makemigrations` on a Postgres dev database gave an empty migration). `ix` keeps today's index names. `ck` is left out because autogenerate never detects unnamed check constraints, so a convention would not reach a migration. Would change if a later round adds check-constraint support.
**Alternatives considered:** SQLAlchemy's documented convention (`uq_%(table_name)s_%(column_0_name)s` and so on): every existing project would get a rename migration. Leave constraints unnamed: SQLite migrations keep failing.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-030 — Admin form: an empty field in a nullable column means NULL; on create the column default applies (2026-12-12)
**Status:** standing
**Decision:** The admin form sends `null` for an empty field in a nullable column, on create and on update; on create a `None` lets the column's `default` or `server_default` apply. A nullable yes/no field is a —/Yes/No select. A select keeps a stored value that is not among its options. This replaces the earlier rule, which was never recorded as a decision, that empty text saves `""`.
**Why:** Before, a nullable date, time, UUID or number could not be left empty or cleared (422), and empty text saved `""` where the column allows `NULL`. Django's form fields do the same (`empty_value=None`). No setting: a column that should hold `""` is declared NOT NULL with `default=""`, so the per-column choice is the configuration. Would change if projects need `""` in nullable columns from the admin.
**Alternatives considered:** A per-model or per-field setting (more surface for a choice the column already expresses); keep `""` for text and send `null` only for non-text types (two rules for one form).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-029 — Deploys do not run `alembic check`; the docs tell developers to (2026-12-12)
**Status:** standing
**Decision:** The production `migrate` service applies committed migrations only. It does not run `alembic check`. `docs/production-deployment.md` and `docs/conventions.md` say that a model change without a migration deploys silently, and tell developers to run `docker compose exec app alembic check` before committing. Extends DEC-028.
**Why:** The stage-1 review asked whether deploys should also catch model changes that never got a migration. `alembic check` compares the models with the live database, so in a deploy any difference made outside migrations would block every deploy. In development the same command answers the real question. Checked on a generated project: it prints "No new upgrade operations detected." and exits 0 when in sync; after adding a column with no migration it exits non-zero and names the `add_column`. The owner took the recommendation on 2026-12-12. What would change our mind: deploys shipping model changes without migrations despite the docs, which would argue for a CI step that runs the check against a fresh database.
**Alternatives considered:** Run `alembic check` in the `migrate` service after `upgrade`: blocks deploys on any database drift. Do nothing: the gap stays undocumented.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-028 — Production compose runs migrations as a one-shot service (2026-12-12)
**Status:** standing
**Decision:** `docker-compose.prod.yml` and `docker-compose.dokploy.yml` get a `migrate` service that runs `python manage.py migrate` once per deploy and exits (`restart: "no"`). `app`, `taskiq-worker` and `taskiq-scheduler` wait for it with `service_completed_successfully`. The dev `docker-compose.yaml` gets none. Round-3 Task 1.13.
**Why:** Before, a deploy started the app on whatever schema the database had; nothing ran `migrate` unless a person did, so new code could run against an old schema. A one-shot service that the app waits on makes the order part of the deploy, and its exit code makes a failed migration fail `up`. The dev compose stays without it because a fresh project has no `alembic.ini` until the first `makemigrations`. Cost: a deploy without committed migrations now fails instead of starting, and a failed migration leaves the app stopped until a good deploy. What would change our mind: deployments that need the old app serving during long migrations.
**Alternatives considered:** Migrate in the app container's start command: every replica of `--scale app=N` would race to migrate, and the worker would not wait. Keep the manual step: the step the docs asked for was the one that got skipped.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-027 — Every framework Redis client times out (2026-12-12)
**Status:** standing
**Decision:** Djast's own Redis clients stop waiting on a Redis that does not answer. The rate limiter gives up after 0.5 s and DEC-011's memory fallback counts instead; the auth client (token blacklist, login lockout, OAuth state), the readiness check and the task result backend give up after 1 s (`socket_timeout` and `socket_connect_timeout`); `.kiq()` gives up after 2 s and raises `SendTaskError`. The values live in code with no setting; query parameters on a Redis URL override them. The task broker's connection gets no socket timeout. Extends DEC-011. Round-3 Task 1.11.
**Why:** With no timeout, a Redis that accepts connections and never answers held a rate-limited request with no limit: the new stalled-Redis test hung past its 20 s cap before the change and passes in under 5 s after it. DEC-011's fallback takes over only when the storage raises, and a stalled Redis raised nothing. slowapi's Redis client is synchronous and blocks the process while it waits, so the limiter gets the shortest bound. The broker connection carries the worker's blocking wait for new tasks, so the enqueue is bounded around `kick` instead. Cost: an enqueue that times out may still have reached Redis, so a caller that retries can queue a task twice (`docs/taskiq.md` says so). What would change our mind: deployments where 1 s is a normal Redis answer time; the URL parameters cover one such deployment without a release.
**Alternatives considered:** A `REDIS_SOCKET_TIMEOUT` setting: one more setting for a value the URL already carries per client. A socket timeout on the broker URL too: it would cut the worker's wait.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-026 — Task retry delays wait in the worker, not through a schedule source (2026-12-12)
**Status:** standing
**Decision:** `_DelayedRetryMiddleware` (`djast/taskiq.py`) overrides `SmartRetryMiddleware.on_send`: the worker sleeps the retry delay, then sends the task again without a `delay` label.
**Why:** taskiq's middleware sends a retry at once with a `delay` label, which the Redis list broker ignores, so retries ran back to back and the label compounded into later delays. A schedule source would survive a worker restart but needs the scheduler running and a Redis schedule source wired into every project. The cost of waiting in the worker: the wait holds one `--max-async-tasks` slot, and a worker stopped during the wait drops the retry. Would change if a project needs retries that survive a restart.
**Alternatives considered:** `SmartRetryMiddleware(schedule_source=...)` with a Redis schedule source; a broker with native delays.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-025 — OAuth callback refusals redirect to the frontend with an error code (2026-12-12)
**Status:** standing
**Decision:** A refused OAuth callback, or a cancel at the provider, redirects to `OAUTH_LOGIN_REDIRECT_URL` (or `OAUTH_LINK_REDIRECT_URL` for a link) with `?error=<code>&provider=<name>`, the code taken from a fixed list on `OAuthError.code` (`docs/auth.md` → Callback errors). Replaces the callback's 400 answers in DEC-017 and DEC-020; the link-start `POST` and the code exchange still answer 400 with JSON.
**Why:** The callback is a browser navigation: a JSON 400 strands the user on an API page, and a cancel at the provider (no `code`) answered 422. A fixed code lets the frontend show its own message and never echoes the provider's error text. The owner chose this for the round-3 plan (`proto/docs/djast-fix-plan-round-3.md`, Task 1.9).
**Alternatives considered:** Keep 400 JSON (the user sees raw JSON). Put the message in the URL (unbounded text in a URL the frontend would display).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-024 — SQLite app and test engines enforce foreign keys; migrations do not (2026-12-12)
**Status:** standing
**Decision:** `prepare_sqlite()` (`djast/db/engine.py`) turns on `PRAGMA foreign_keys` and emits `BEGIN` before a savepoint that would otherwise open the transaction. The app engine (`djast/database.py`) and the test engine (`conftest.py`) use it; `build_engine()` does not, so Alembic runs with foreign keys off.
**Why:** On SQLite the suite and a SQLite dev database accepted orphan rows and ignored `ON DELETE CASCADE`, and a savepoint released first committed its writes, so tests passed that fail on PostgreSQL. Alembic rebuilds a SQLite table by copy, drop and rename; with foreign keys on, the drop would cascade-delete child rows. Would change if Alembic's batch mode stops dropping the old table.
**Alternatives considered:** Turn it on in `build_engine()` (breaks migrations, above). The SQLAlchemy docs recipe that takes over every `BEGIN` (wider change than the savepoint case needs). Keep skipping foreign-key tests on SQLite.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-023 — A real Dokploy deploy no longer gates v0.2.0 (2026-12-12)
**Status:** standing
**Decision:** Milestone Stage D's real Dokploy deploy is dropped. The Dokploy compose file (D1, 543a362) stays in the template as built and checked locally; `v0.2.0` is tagged without a real Dokploy deploy.
**Why:** The owner decided it on 2026-12-12: Dokploy is not important for now, because it may later be replaced by the owner's own deploy scripts (parked in `proto/IDEAS.md`). The plan's deploy tasks keep their local checks on a scratch production stack. What would change our mind: a project that needs Dokploy before the replacement exists.
**Alternatives considered:** Deploy on Dokploy now, or after the round-3 fixes (the plan's former assumption A3).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-022 — Every round-3 fix lands before the v0.2.0 tag (2026-12-12)
**Status:** standing
**Decision:** All fixes in [djast-fix-plan-round-3.md](docs/djast-fix-plan-round-3.md) ship in `v0.2.0`, in the plan's order; the tag waits for the last of them.
**Why:** The owner decided it on 2026-12-12. One release then carries every schema and deploy change of the round, so projects update and re-run `makemigrations` once, and the real Dokploy deploy before the tag covers the plan's deploy changes. The cost is a later tag; the owner accepted it. What would change our mind: a fix that turns out much larger than designed.
**Alternatives considered:** Tag earlier with part of the fixes and ship the rest in `v0.3.0`.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-021 — The verified-address rule for linking is a setting, on by default (2026-12-08)
**Status:** standing
**Decision:** Adds to DEC-018. `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL: bool = True` in `settings.py`, overridable from the environment like every setting. When false, `ensure_can_link` skips the check and an unverified user can link. The settings comment, `prod.env.example`, `docs/auth.md` and the production checklist in `docs/security.md` say what turning it off risks.
**Why:** The owner asked for it on 2026-12-08: Djast is a framework, so the project's developer decides. DEC-018's main cost is that with `EMAIL_VERIFICATION="none"` (the default) password users must verify before linking, and a project that cannot send email leaves them unable to link at all. The default stays on so a new project is safe without action. Turning it off fits projects whose users cannot sign up with an address they do not own, for example when only admins create accounts. What would change our mind: evidence that projects turn it off without that condition, then a stronger warning or a startup check.
**Alternatives considered:** Keep the rule fixed (DEC-018 as written): safe, but no way out for projects without email. Default off: simpler first run, but new projects open to the takeover DEC-018 describes.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-020 — Every OAuth flow finishes in the browser that started it (2026-12-08)
**Status:** standing; the callback's 400 answers replaced by DEC-025
**Decision:** The social login gets the same browser check as the link flow. `GET /auth/oauth/{provider}/authorize` sets the state in an `oauth_state` cookie (HttpOnly, SameSite=Lax, 5 minutes, path `/auth/oauth`); the callback refuses a browser without the matching cookie (400 "This sign-in was not started in this browser."). The one-time code is bound too: its Redis entry keeps the state, `POST /auth/oauth/token` refuses a browser whose cookie does not match (400 "Invalid or expired authorization code.") and clears the cookie on success. The link flow's cookie is renamed from `oauth_link_state` (DEC-017) to the shared `oauth_state`.
**Why:** The owner approved the fix on 2026-12-08. Without it, a sign-in URL started by one person and opened by another signs the second person in to the first person's account (OAuth login CSRF, RFC 6749 section 10.12). Binding only the callback is not enough: the sender could pass on the code URL instead, so the code exchange checks the cookie too. The exchange already sets the refresh cookie, so frontends already call it from the browser with credentials: no new frontend requirement. One cookie for both flows keeps one check in one place. What would change our mind: a client that exchanges the code outside the browser, such as a server-side frontend.
**Alternatives considered:** Bind only the callback: the code URL stays open to the same trick. A separate cookie per flow: two names and two checks for the same rule. PKCE with the verifier in the cookie: protects the provider code, but the browser check is what stops this, and the state cookie already gives it.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-019 — Linking a provider asks for the password; users without one link without it (2026-12-08)
**Status:** standing
**Decision:** Adds to DEC-017. `POST /auth/oauth/{provider}/link` takes `{"password": "..."}`. A user who has a password must send the right one: missing → 400 "Enter your password to link a provider.", wrong → 400 "Password is incorrect.", no cookie either way. A user who signed up with a provider has no password and links without one. The endpoint now uses the `/change-password` rate limit (`AUTH_RATE_LIMIT_CHANGE_PASSWORD`, 3/minute) instead of the OAuth one.
**Why:** The owner chose this on 2026-12-08: a stolen access token alone should not be enough to attach someone else's provider account to a user. For users without a password the owner chose option (a), link without it: their account already depends on a social login, so a password check adds little, and the other options (set a password first, or sign in again with the current provider) add friction or a second OAuth round trip. The stricter rate limit fits an endpoint that now checks a password. What would change our mind: a need to protect provider-only accounts the same way, then re-authentication through the current provider.
**Alternatives considered:** (b) require provider-only users to set a password first; (c) require them to sign in again with their current provider; no password step at all (the state before).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-018 — Linking a provider needs a verified address (2026-12-08)
**Status:** standing; made a setting, on by default, by DEC-021
**Decision:** Adds to DEC-017. A user with any unverified `EmailAddress` row cannot link a provider: `POST /auth/oauth/{provider}/link` answers 400 "Verify your email address before linking a provider." and sets no cookie, and the callback refuses the same way. An account with no `EmailAddress` row can link. An unknown provider still answers 404 first.
**Why:** A fresh review of the link flow found that anyone could sign up with another person's address (unverified), link their own Google or GitHub account, and keep signing in with it after the real owner took the account back through a password reset. A password reset mails only `EmailAddress` rows, so an account without one has nothing to reclaim. The callback repeats the check in the one function that writes the link, so no path links without it. Proposed by the agent from that review; the owner confirms. What would change our mind: projects that never verify addresses (then nobody could link).
**Alternatives considered:** Check only the primary address: a second, unverified address is the same risk. Check only at the start: a state stored before the check would still link. Step-up re-authentication before linking: covers a stolen access token, not this case; left with the owner.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-017 — Social login never links automatically; a logged-in user links a provider (2026-12-08)
**Status:** standing; the callback's 400 answers replaced by DEC-025
**Decision:** Replaces DEC-013's linking rule. The OAuth callback never joins an existing account: when an account already holds the provider's address, it answers 400 and creates nothing. A logged-in user links a provider with `POST /auth/oauth/{provider}/link`, which returns the provider's consent URL and sets an `oauth_link_state` cookie (HttpOnly, SameSite=Lax, 5 minutes, path `/auth/oauth`). The usual callback finds the user's id in the Redis state (`provider:user_id`), requires the cookie to equal the state, links the identity whatever the emails, issues no tokens, and redirects to the new `OAUTH_LINK_REDIRECT_URL?provider=…`. It refuses an identity linked to another account and a second identity on the same provider; linking the same identity again changes nothing. DEC-014 (new accounts only for addresses the provider vouches for) and DEC-013's lowercase and unverified-Google rules stand.
**Why:** The owner chose this on 2026-12-08: only one project runs on Djast, so the behaviour change costs little, and future projects should get the clean model. Linking becomes a choice the account holder makes while logged in, not an inference from matching emails; it is django-allauth's default and DEC-013's own "what would change our mind". The cookie ties the link to the browser that started it: without it, a consent URL sent to someone else would attach their provider account to the sender's user. It is set on the authenticated `POST`, which only the logged-in user's frontend can make. The callback URL is reused so no new redirect URI must be registered with the providers. What would change our mind: a project that needs linking without a logged-in session.
**Alternatives considered:** Keep DEC-013's safe automatic linking beside the link flow (recommended by the agent): no change for existing projects, but two ways to link and the email rules stay. A separate link callback URL: a second redirect URI to register per provider. A one-time link ticket passed through the authorize redirect: whoever holds the ticket can make another browser start the link, which defeats the browser check.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-016 — Copier renders only `template/`, into the destination; projects ship an answers file and keep `dev.env` on update (2026-12-08)
**Status:** standing
**Decision:** The template folder `{{ project_pascal }}/` becomes `template/`, set as `_subdirectory`, so `copier copy gh:AGTGreg/Djast my-project` makes `my-project/` the project (no `MyProject/` level). `template/{{ _copier_conf.answers_file }}.jinja` writes `.copier-answers.yml`. Copier renders `dev.env.example`; the secrets task creates `dev.env` from it only when `dev.env` is missing. The repository-root `_exclude` entries go: nothing outside `template/` ships.
**Why:** The owner chose this on 2026-12-08 to make `copier update` work. Copier updates only when the folder it wrote into is inside a git repository, and the answers file lands in that folder; the old layout put both in the outer folder, while the generated README treats `MyProject/` as the repository. A real update test showed the old secrets task gave `dev.env` a new `SECRET_KEY` and database password, which an existing Postgres volume rejects; with the example rendered and `dev.env` left alone, the update kept `dev.env` and brought a new setting into `dev.env.example`. Generated output is otherwise unchanged (same files and contents, verified). Would change our mind: a Copier version that runs updates outside git.
**Alternatives considered:** Keep the layout and make the outer `my-project/` folder the repository (one file, but it contradicts the generated README and leaves the repository without a root README); park the answers file again; `_skip_if_exists: [dev.env]` instead of rendering the example (one line, but new settings would never reach a project).
**Owner:** Greg (owner); Claude (implementation).
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-015 — Djast's user documentation lives in the repository, not in generated projects (2026-12-07)
**Status:** standing
**Decision:** The user documentation moves from `{{ project_pascal }}/docs/` and `{{ project_pascal }}/quickstart.md` to the repo root `docs/`, which `/docs` in `copier.yml` keeps out of generated projects. `docs/README.md` indexes it. A generated project ships only its `README.md`, which links each page on GitHub at the commit the project was generated from (Copier's `_copier_conf.vcs_ref_hash`, falling back to `master`) and lists the rules that matter most from `docs/conventions.md`. This replaces DEC-006's rule that the rules move into the project's `docs/`; the rest of DEC-006 stands (no `CLAUDE.md`, no `CHANGELOG.md`).
**Why:** Owner's request, 2026-12-07: a generated project should have a clean structure, and the documentation should be public and easy to find in the repository, where future agent skills can read it. Links pinned to the generating commit keep matching the project's code after Djast changes. Cost: a generated project has no offline copy of the docs, and one generated from an unpushed local commit has dead links until that commit is pushed. What would change our mind: people or agents in generated projects missing rules that only the linked docs carry.
**Alternatives considered:** Keep the docs in every project (DEC-006): each project carries framework docs it does not maintain. Link to `master`: the links drift from the project's code.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

---

## DEC-014 — Social login creates an account only for an address the provider vouches for; a password reset verifies the address (2026-12-07)
**Status:** standing
**Decision:** Replaces DEC-013's rule that a new social account may hold an address the provider is not authoritative for (unverified). Now the callback answers 400 for a new identity whose address the provider does not vouch for (in practice Google with neither a Gmail address nor `hd`), so every social account's address is verified. A completed password reset marks the user's primary address verified. Google's `email_verified` is checked only for a new identity; an already-linked identity signs in as before.
**Why:** The branch's whole-branch review (2026-12-07) found that an unverified social account still held the address against its real owner, and in `mandatory` mode got tokens without verifying. It also found that in `mandatory` mode a real owner who resets the password after someone else signed up with their address is locked out: the reset invalidates the signup's verification link, login answers 403, and `/resend-verification` needs a login. A reset link that reached the mailbox proves control of the address. The owner chose both fixes. What would change our mind: a "connect a provider" flow (IDEAS.md), which would give those Google users a safe way in.
**Alternatives considered:** Keep those sign-ups but refuse tokens in `mandatory` mode until verified, and send a verification mail at creation: the account still holds the address against its owner. Ship as built: leaves the `mandatory` gap open. For the lockout, document that an admin must step in: leaves the real owner locked out.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-013 — Social login links to an existing account only when both sides prove the address (2026-12-07)
**Status:** its rule on new social accounts replaced by DEC-014, its linking rule by DEC-017; the lowercase and unverified-Google rules stand
**Decision:** A new provider identity links to an existing account only when the provider is authoritative for the address (Google: a Gmail address, or a Workspace account marked with `hd`; GitHub: an address from its emails list marked verified) **and** that account's `EmailAddress` row for the address is verified. Otherwise the callback answers 400 and never creates a second account. A new social account's address is verified only when the provider is authoritative. Google logins whose email Google reports as unverified are refused. Email addresses are stored and compared in lowercase, the whole address. Plan: [fix-oauth-linking-email-case.md](docs/fix-oauth-linking-email-case.md).
**Why:** Linking on a bare email match trusts two claims nobody checked: the local account's address (signup never proves it) and the provider's (OIDC Core §5.7: only an issuer authoritative for the address may be trusted for it; Google's guide names Gmail and `hd` as those cases). Sudhodanan & Paverd (USENIX Security 2022) describe the pre-hijacking that follows. The owner chose to keep linking where it is safe. Lowercase as django-allauth does, which tried case-preserving matching and dropped it. What would change our mind: a "connect a provider" flow for logged-in users, which would let linking stop being automatic.
**Alternatives considered:** B, the same plus a "connect a provider" flow for logged-in users: most complete, but a new endpoint and frontend work for every project (parked in IDEAS.md). C, never link automatically (allauth's default): safest, drops the convenience the owner wants. Compare case-insensitively but keep the typed case: allauth used this and dropped it.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-012 — Refresh-token reuse commits its revocation before the 401 (2026-12-07)
**Status:** standing
**Decision:** When a rotated refresh token is presented after the grace window, `refresh_access_token` revokes every refresh token of that user, commits the request session, then blacklists the user's access tokens in Redis, then raises `InvalidToken`. A narrow exception to "endpoints never commit" (DEC-010): a security revocation must outlive the error response. Plan: [fix-refresh-reuse-revocation.md](docs/fix-refresh-reuse-revocation.md).
**Why:** RFC 9700 §4.14.2 says the server "will revoke the active refresh token" when an invalidated one is presented, and `docs/auth.md` / `docs/security.md` promise all sessions are revoked. The code wrote the revocation and then raised; DEC-010's session rolls back on any exception, so the revocation was undone (measured on a live instance: the active token still refreshed with 200). The commit sits in `auth_backend`, so the guarantee does not depend on how a caller handles the exception. The database write comes before Redis, so a Redis failure cannot lose it (tested). What would change our mind: a request-session design with an explicit "commit even on error" hook.
**Alternatives considered:** Write the revocation through a second session: the request may already hold write locks from `cleanup_expired_refresh_tokens`'s DELETE, so a second connection could wait on the first (inferred from lock rules, not measured). Return the 401 instead of raising, so the endpoint "returns" and commits: the guarantee would depend on every caller, and the current view re-raises, which is how this broke.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-011 — Rate limits count in process memory while Redis is down (2026-12-04)
**Status:** standing
**Decision:** A `RATE_LIMIT_MEMORY_FALLBACK` setting, on by default, is passed to slowapi as `in_memory_fallback_enabled`. With the limiter's Redis down, rate-limited endpoints keep serving and keep limiting, counted per process; slowapi logs a warning and moves back to Redis once it answers. `build_limiter` also removes the handler slowapi adds that drops its log records, so the warning shows without any logging setup. Replaces DEC-008's mechanism (`swallow_errors`, setting `RATE_LIMIT_FAIL_OPEN`). Task B2.
**Why:** B2's test showed DEC-008 does not work. In slowapi 0.1.10, a decorated endpoint answers 500 with `swallow_errors=True` too: after the swallowed storage error the decorator reads `request.state.view_rate_limit`, which was never set (probe: 500 on all five calls). The in-memory fallback serves (probe: 200, 200, 200, 429) and still throttles, which is closer to D3's intent than serving without limits. Cost: with N worker processes a client can make up to N times the limit during the outage; `docs/security.md` says so. What would change our mind: a slowapi release that fixes `swallow_errors`, or a need to share counts across processes during an outage.
**Alternatives considered:** `swallow_errors` as DEC-008 decided: still 500. Both flags together: same result as the fallback alone (probe). Catching the storage error in Djast's own middleware: more code for the same outcome.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-010 — get_async_session itself commits before the response, for every caller (2026-12-03)
**Status:** standing
**Decision:** `get_async_session` becomes a plain dependency over a private generator taken with `scope="function"`. Every `Depends(get_async_session)`, in Djast or in a project, with or without a scope, shares one session per request, which commits when the endpoint returns and before the response is sent. No call site changes. Replaces DEC-007's mechanism (a `scope="function"` at each of Djast's own sites). Task A5.
**Why:** Building DEC-007 showed a conflict with it. FastAPI caches a dependency per request by callable and scope (checked in FastAPI 0.149.0's source and by a probe), so `Depends(get_async_session)` and `Depends(get_async_session, scope="function")` in one request give two sessions. `get_current_user` is shared with project endpoints, so DEC-007 would have handed any project endpoint written the usual way a second session: saving the loaded user through it raises SQLAlchemy's "already attached to session" error, and the endpoint's own writes land in a second transaction that still commits after the response. The wrapper makes that impossible, and probes showed it keeps `dependency_overrides[get_async_session]` working (all test fixtures use it) and works at the FastAPI floor 0.135.1. Wider effect, for the owner to accept at PR review: project endpoints also commit before the response, and anything written to the session after the response starts (background tasks, streaming bodies, teardown of a project's own yield dependency) is lost; `docs/models.md` says so.
**Alternatives considered:** DEC-007 as written plus a `SessionDep` alias at all 23 sites and in the docs: still silently wrong for the plain spelling FastAPI's docs teach. Docs only (D2's other option): leaves G16 in Djast's own endpoints.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-009 — Generated projects commit dev.env.example and git-ignore dev.env (2026-12-03)
**Status:** standing; since DEC-016 Copier renders `dev.env.example` and the task creates `dev.env` from it
**Decision:** The secrets task writes `dev.env.example` (with the `GENERATE_ME` placeholders) before it fills `dev.env`, and the generated `.gitignore` ignores `dev.env`. A teammate who clones a project copies the example to `dev.env` and fills it in. Task A3 of [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md).
**Why:** The owner approved recommendation D5 on 2026-12-03. Today the filled `dev.env` (a fresh `SECRET_KEY` and database password) is not ignored (finding Q1), and the secrets task also writes the database password into a commented line (Q2); both were confirmed by a generate. The settings guard already refuses `GENERATE_ME` at start-up (`app/djast/settings.py.jinja:15-22`), so a copy left unfilled fails loudly.
**Alternatives considered:** Keep committing `dev.env`. Ship a script that teammates run to regenerate the secrets: more code for the same result.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-008 — Rate limits fail open when Redis is unreachable (2026-12-03)
**Status:** replaced by DEC-011
**Decision:** A `RATE_LIMIT_FAIL_OPEN` setting, on by default, is passed to slowapi as `swallow_errors`. With Redis down, rate-limited endpoints serve requests without limits instead of answering 500. Task B2 of [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md).
**Why:** The owner approved recommendation D3 on 2026-12-03. The limiter is built with no `swallow_errors` today (`app/djast/rate_limit.py:6-10`), so a Redis outage turns every rate-limited endpoint into a 500 (finding G17, as reported; B2 reproduces it first). A rate limit is a throttle, not an access check. A project that wants fail-closed turns the setting off.
**Alternatives considered:** Default off, which keeps today's 500s. No setting at all.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-007 — Djast's own write endpoints commit before the response is sent (2026-12-03)
**Status:** replaced by DEC-010
**Decision:** Djast's own endpoints that write get their session with `scope="function"`, so the commit runs when the endpoint returns, before the response goes out. `docs/models.md` teaches the same for application endpoints. Task A5 of [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md).
**Why:** The owner approved recommendation D2 on 2026-12-03. With a request-scoped yield dependency the response can leave before the dependency's commit, so a client can receive "201 Created" before the row exists and a follow-up request may not see it (finding G16, seen downstream in dev logs; A5 reproduces it first). Django developers expect a write to be durable once the response arrives. What would change our mind: a test showing the installed FastAPI already commits before sending.
**Alternatives considered:** Change the docs only and leave Djast's endpoints as they are.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-006 — Generated projects no longer ship CLAUDE.md or CHANGELOG.md (2026-12-03)
**Status:** standing; its rule that the docs ship in the project replaced by DEC-015
**Decision:** `{{ project_pascal }}/CLAUDE.md.jinja` and `{{ project_pascal }}/CHANGELOG.md` are deleted from the template. The rules they carried move into the project's `docs/` (a new `docs/conventions.md`, plus `docs/testing.md`), and the generated `README.md` takes over the docs index. This lands as task A1 of [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md). It replaces three things: the `AGENTS.md` hard rule that keeps the `CHANGELOG.md` seed, the convention pointer to `CLAUDE.md.jinja`, and DEC-003's sentence "The generated project's own `{{ project_pascal }}/CHANGELOG.md` is unaffected". The `AGENTS.md` lines and the `copier.yml` comments change in the A1 branch, so the rules keep matching what ships. DEC-003's body stays frozen.
**Why:** Owner's decision, 2026-12-03, on finding B6 of a downstream findings report: a generated project should not carry these two files, and the project that reported it deleted both by hand. Consequence: a generated project has no agent rules file by default; whoever works in it reads `README.md` and `docs/`. What would change our mind: agents in generated projects repeatedly missing the docs.
**Alternatives considered:** Keep shipping both (the rule until now). Exclude them in `copier.yml` instead of deleting them: rejected, because excluded files stay in the template as dead text to maintain.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-005 — Release tags follow semantic versioning (2026-12-01)
**Status:** standing
**Decision:** Release tags are `vMAJOR.MINOR.PATCH`. Before 1.0, MINOR goes up for features or for changes that generated projects must act on, and PATCH for fixes only. The tag goes on `master` after the PR merges; steps in `AGENTS.md` → "Working on the code".
**Why:** Copier picks the latest tag by version order, so tags need a scheme it can sort; `v0.1.0` already follows this form. The agent proposed it in the 2026-12-01 integration audit; the owner approved it.
**Alternatives considered:** Date-based tags. Not chosen: they say nothing about whether an update needs action in a generated project.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-004 — Proto's plain-language rules govern answers in this project (2026-12-01)
**Status:** standing
**Decision:** The plain-language block in `AGENTS.md` decides how agents answer the owner here: plain full English sentences, direct answers under 50 words, a confidence percentage on every answer. In this project it replaces the global 150-word answer rule and the terse "caveman" output mode.
**Why:** Owner's decision: proto's rules are better defined and battle-tested.
**Alternatives considered:** Keep the global 150-word rule and caveman mode — rejected by the owner.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-003 — Changes are recorded in the worklog; the root CHANGELOG is removed (2026-12-01)
**Status:** standing
**Decision:** The root `CHANGELOG.md` is deleted. Every change is recorded in `proto/WORKLOG.md` per the worklog protocol, with detail in commit messages and `DEC-###` entries. The generated project's own `{{ project_pascal }}/CHANGELOG.md` is unaffected.
**Why:** Owner's decision: the proto worklog is the single record of changes. The old entries stay readable in git history and in the `v0.1.0` tag.
**Alternatives considered:** Keep `CHANGELOG.md` as public release notes next to the worklog — rejected by the owner. If users need release notes, GitHub Release notes on each tag can carry them without a file in the repo.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-002 — Proto workspace lives on master, excluded from generated projects by Copier (2026-12-01)
**Status:** standing; since DEC-016 the workspace stays out because Copier renders only `template/`, not through `_exclude`
**Decision:** `AGENTS.md`, `CLAUDE.md` and `proto/` are committed on `master` and listed root-anchored in `copier.yml` → `_exclude` as `/AGENTS.md`, `/CLAUDE.md`, `/proto`.
**Why:** The record stays next to the code on every branch, and no generated project receives it. Verified on 2026-12-01 by generating at HEAD before the change (workspace leaked) and after (gone; `MyProject/` identical to the v0.1.0 output apart from generated secrets). The root anchor is required: an unanchored `CLAUDE.md` would also strip `{{ project_pascal }}/CLAUDE.md`. `/proto` takes no trailing slash: `/proto/` left an empty `proto/` folder in every generated project. Consequence: the workspace is public on GitHub, so nothing client-specific or secret goes in it (hard rule in `AGENTS.md`).
**Alternatives considered:** The workspace on a dev branch only, with `master` as the clean template — rejected in DEC-001.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-001 — One branch per change, PR to master, releases as tags; no dev branch (2026-12-01)
**Status:** standing
**Decision:** Every fix or feature gets its own branch off `master` and merges through a PR. There is no long-lived dev branch. A release is a version tag on `master`; `v0.1.0` = 565de36.
**Why:** `master` is what Copier ships, so it needs a release gate, and a tag is one: `copier copy` builds from the latest tag by default (verified 2026-12-01 — output "Copying from template version 0.1.0"), so merged but untagged work reaches no new project. A dev branch would add a second merge step for a single maintainer. What would change our mind: several maintainers needing a shared integration branch.
**Alternatives considered:** A dev branch carrying the proto workspace, with `master` as the clean template. Rejected: git cannot keep files on one branch through merges — every release merge would carry the workspace into `master` or hit modify/delete conflicts.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._
