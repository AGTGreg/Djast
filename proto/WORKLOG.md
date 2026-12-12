# Worklog — session handoff

Protocol: `AGENTS.md` → "WORKLOG.md protocol" (write moments, exact entry format, tags, rotation). Newest entry first, under the `---`.

---

## 2026-12-13 00:34 — Stage 2 merged (#57-#89) [tags: workspace]
**Done:** Checked the owner's merge: PRs #57-#89 all merged straight into `master` (33 merge commits, DEC-039), `master` = 10cd8f9 matches the stack's top commit ca00d90 exactly, no open PRs, and every stage-2 branch is gone from the remote. Local `master` pulled. STATE updated.
**Open state:** This record sits on local branch `chore/log-stage-2-merge`, not pushed; it rides with the next PR. The 33 merged local branches still exist. Stage 3 (private) waits for the owner's go-ahead.
**Commits:** none

## 2026-12-13 00:10 — Stage 2 pushed: PRs #57-#89 [tags: workspace]
**Done:** On the owner's go-ahead, pushed the 33 stage-2 branches and opened PRs #57-#89, each based on the branch below (#57 on `master`). Bodies built from the fix commits' messages, leak-checked; each says to merge the one below first with a merge commit (DEC-039). Spot check: #57, #73, #84, #89 mergeable, each with only its own commits. The stack has 33 branches, not the 32 the previous entry said.
**Open state:** PRs #57-#89 open, waiting for the owner to merge them bottom-up. Stage 3 (private) and the `v0.2.0` tag follow.
**Commits:** none

## 2026-12-13 00:05 — Stage-2 landing decided; review minors parked [tags: workspace, audit]
**Done:** GitHub repo `AGTGreg/Djast`: "delete head branches on merge" turned on (owner's go-ahead). DEC-039: the stacked PRs merge bottom-up straight into `master`. `proto/IDEAS.md`: the stage-2 review's minors and the SMTP failure-log item, parked by the owner. STATE updated.
**Open state:** 32 stage-2 branches local, nothing pushed; waiting on the owner's go-ahead to push and open the PRs.
**Commits:** 3edb213

## 2026-12-13 00:00 — Stage-2 whole-stack review and fix pass [tags: audit, admin, docs]
**Done:** Fresh Opus review over 8816f29..55cf3b0: no Critical, 1 Important, 8 Minor. Fixed on `fix/stage-2-review`: admin `field_options` listing `(str, Enum)` members now sends their values (`registry.py`, new test), `docs/admin.md` line; `docs/conventions.md` SPA rule matches Task 2.31 (re-graded to Important). Checked every pinned package has a Linux arm64 or pure-Python wheel. Suite 550/545. Deferred minors and rulings are in the ledger, for the owner.
**Open state:** Branch `fix/stage-2-review`, local, stacked on 2.31. Nothing pushed. Owner to decide how the stacked PRs land.
**Commits:** 07609cd

## 2026-12-12 23:37 — Task 2.31: SPA guide builds into a committed build_output/ [tags: docs, deploy]
**Done:** `docs/building_an_spa.md`: Vite `outDir: 'build_output'`, commit it and check with `git check-ignore`; hooks use `build_output` and the main one warns when it is missing; §6 nginx example replaced by one paragraph; Reference updated. `template/app/.dockerignore`: `**/node_modules/`, `**/.vite/`; migrations comment says `migrate` exits 1. Scratch project: `build_output` tracked; build context drops both folders (old file kept them) and keeps both bundles. Own instance: hook warns without a bundle; `/myapp/` and a client route serve its `index.html`. Suite 549/544.
**Open state:** Branch `docs/spa-build-output`, local, stacked on 2.30. Stage 2 (Tasks 2.1-2.31) implemented; whole-stack review pending.
**Commits:** 8583985

## 2026-12-12 23:32 — Task 2.30: README's boolean example reads False and stays editable [tags: docs]
**Done:** `README.md` Models: `from sqlalchemy import String, false`; `is_active` uses `default=False, server_default=false()`. Throwaway probe on in-memory SQLite: the old `server_default="false"` read `True` and matched no filter; the new column reads `False`, `filter(is_active=False)` returns the row, and the admin schema marks it editable. Suite unchanged (docs only).
**Open state:** Branch `docs/readme-boolean-server-default`, local, stacked on 2.29.
**Commits:** 0aa6d97

## 2026-12-12 23:29 — Task 2.29: the quick start runs the first migrations [tags: docs]
**Done:** `template/README.md.jinja`: Quick Start adds a second-terminal block (`makemigrations "initial"` once for a new project, `migrate`, `createsuperuser`) and a line for teammates on a clone (`migrate` only); Migrations section says what the first `makemigrations` creates and that a deploy fails without it committed. `README.md`: same block, no "ready to run", CLI block runs in the app container. Folder-reuse note above its `up` block in `README.md` and `docs/quickstart.md`. Checked in fresh scratch projects (both modes) and a clone: signup 201, admin login 200.
**Open state:** Branch `docs/first-run-migrations`, local, stacked on 2.28.
**Commits:** 0d54962

## 2026-12-12 23:22 — Task 2.28: DB_POOL_SIZE and DB_MAX_OVERFLOW size the connection pool [tags: core, deploy, docs]
**Done:** `settings.py.jinja`: `POOL_SIZE` and `MAX_OVERFLOW` from `DB_POOL_SIZE`/`DB_MAX_OVERFLOW` (empty keeps 20 + 10; a non-number stops at import). `dev.env.example` 20 + 10, `prod.env.example` 10 + 10 with the 80-of-97 comment. Test `test_pool_settings_come_from_the_environment`. Docs: `production-deployment.md` "Database connections" (sizing rule, scaled example), security.md bullet and two table rows, models.md env block. Suite 549/544.
**Open state:** Branch `fix/db-pool-env-settings`, local, stacked on 2.27.
**Commits:** 28e0414

## 2026-12-12 23:15 — Task 2.27: app image installs pinned versions from constraints.txt [tags: deploy, docs, workspace]
**Done:** `template/app/Dockerfile`: no apt step or pip upgrade; installs `requirements.txt` with `constraints.txt` (new, a plain `pip freeze` of a fresh build; `PIP_NO_CACHE_DIR=1` so the sdist build leaves no cache). `requirements.txt`: comment, starlette upper bound. Test `test_constraints.py`. Docs: `conventions.md` "Dependencies", both README trees, AGENTS.md release step. DEC-038. Image 858 MB → 375 MB, no compiler; freeze diff empty. Suite 548/543, Postgres 548. Correction: the entries for Tasks 2.3 to 2.26 and DEC-034 to DEC-037 carry estimated times; their commits ran on 2026-12-12 between 20:22 and 22:59 (`git log` has each time).
**Open state:** Branch `fix/app-image-constraints`, local, stacked on 2.26.
**Commits:** 69d2794

## 2026-12-13 05:25 — Task 2.26: GRANIAN_WORKERS sets the app's worker count [tags: deploy]
**Done:** `template/app/Dockerfile`: `ENV GRANIAN_WORKERS=2`, `--workers 2` dropped from `CMD`. `prod.env.example.jinja`: commented "App server (Granian)" block. `docs/production-deployment.md`: new `CMD`, per-worker memory cost, respawn and recycling variables (off), Scaling and Differences rows. Scratch image: 3 workers with the variable, 2 without; respawn opt-in still recovers a killed worker. Suite 547/542.
**Open state:** Branch `fix/granian-workers-env`, local, stacked on 2.25.
**Commits:** 0a90f58

## 2026-12-13 05:00 — Task 2.25: index RefreshToken.user_id; drop six unused auth indexes [tags: auth, core]
**Done:** `auth/models.py`: `RefreshToken.user_id` indexed; `index=True` removed from `RefreshToken.issued_at`, `used_at`, `revoked_at`, `replaced_by_key`, `EmailAddress.primary`, `OAuthAccount.provider` (each only filtered beside an indexed column; grep checked). `auth/tests/test_models.py`: one test (failed first on `user_id`). Dev instance: `makemigrations` gives 6 drops + 1 create; `migrate` and `alembic check` pass. Suite 547/542; Postgres 547.
**Open state:** Branch `fix/refresh-token-user-index`, local, stacked on 2.24. Release note: projects run `makemigrations` and `migrate`; large tables may want a concurrent index build.
**Commits:** e86570a

## 2026-12-13 04:40 — Task 2.24: production lists the email link URLs and warns on localhost [tags: core, deploy, docs]
**Done:** `djast/settings.py.jinja`: with `DEBUG` off, a startup WARNING per link URL (and OAuth redirect URLs when a provider is on) whose host is localhost, 127.0.0.1 or `yourdomain.com`. `prod.env.example.jinja`: the two URLs get their own "required once the app sends email" section. `djast/tests/test_settings_guards.py`: four tests (three failed first). Docs: security checklist, `production-deployment.md` step 1 and reference table, `auth.md`. Rendered and compiled in a scratch project. Suite 546/541.
**Open state:** Branch `fix/prod-email-link-urls`, local, stacked on 2.23.
**Commits:** 8a03f04

## 2026-12-13 04:10 — Task 2.23: a login no longer voids an email verification link [tags: auth]
**Done:** `auth/utils/tokens.py`: `_make_hash_value` adds the login timestamp to reset tokens only; verification tokens keep password, `is_active`, address and verified flag. Tests: two in `test_tokens.py` (one guard) and one end-to-end in `test_verification.py` (failed first with 400). `docs/auth.md`: signed state and "a login does not invalidate a verification link". Suite 542/537.
**Open state:** Branch `fix/verification-link-survives-login`, local, stacked on 2.22.
**Commits:** c5998d5

## 2026-12-13 03:55 — Task 2.22: docs state the login lockout's trade-off [tags: docs, auth]
**Done:** `docs/security.md` Brute-Force Protection: a trade-off paragraph (count per login name; anyone who knows it can lock the account, admins included; correct password refused while locked; how the attempts setting trades off), and a production-checklist item for both lockout settings. `docs/auth.md`: one pointer sentence. Every claim checked against `auth_backend.py`. Docs only; suite 539/534.
**Open state:** Branch `docs/lockout-tradeoff`, local, stacked on 2.21.
**Commits:** 4c13be7

## 2026-12-13 03:45 — Task 2.21: GET /auth/oauth/links is rate limited [tags: auth]
**Done:** `auth/views.py`: `oauth_links` takes `AUTH_RATE_LIMIT_USER_ME` and a `request` parameter, like `/users/me`. `auth/tests/test_rate_limit.py`: a test that every auth route has a limit (failed first with `['/oauth/links']`). `docs/security.md`: the "User info" row names both endpoints. Suite 539/534.
**Open state:** Branch `fix/oauth-links-rate-limit`, local, stacked on 2.20.
**Commits:** 4e61694

## 2026-12-13 03:30 — Task 2.20: CSRF cookie uses Path=/ [tags: auth]
**Done:** `djast/utils/csrf.py`: `set_csrf_cookie` and `delete_csrf_cookie` use `Path=/`, so `csrf_protect` works on endpoints outside `/auth`; docstring examples updated. `auth/tests/test_views.py`: one test (failed first with 403). `docs/conventions.md`: the CSRF paragraph describes the helpers and the path. Suite 538/533.
**Open state:** Branch `fix/csrf-cookie-root-path`, local, stacked on 2.19.
**Commits:** 79bfae4

## 2026-12-13 03:10 — Task 2.19: unexpected auth errors are logged [tags: auth, tasks]
**Done:** `auth/views.py`: signup, login and token refresh log their generic 500s with a traceback; forgot-password logs an unsent reset email (user id only). `auth/utils/auth_backend.py`: `create_user` logs an unsent verification email. Conflict with an existing test (the refresh-reuse Redis failure is logged by type only): the reuse branch now raises a fixed-message `RuntimeError` from None, so no Redis text reaches the view's traceback. `djast/taskiq.py`: retry docstring matches 2.18's grace period. Tests: five new cases (failed first). Suite 537/532.
**Open state:** Branch `fix/log-auth-failures`, local, stacked on 2.18.
**Commits:** f16b7b1, ee9ad9f, 9a32d41

## 2026-12-13 02:35 — Task 2.18: production worker gets 60 s to finish its tasks [tags: deploy, tasks]
**Done:** `template/docker-compose.prod.yml` and `template/docker-compose.dokploy.yml.jinja`: `stop_grace_period: 60s` on `taskiq-worker` (config renders `1m0s`; scheduler unchanged). Scratch-project probe: a 30 s task finished on `stop` (exit 0); with 10 s it was killed (exit 137). `docs/taskiq.md`: "Delivery guarantee" (at-most-once, idempotent retries, `RedisStreamBroker` opt-in) and the retry-wait bullet. DEC-037. Suite 532/527.
**Open state:** Branch `fix/worker-grace-period`, local, stacked on 2.17. `_DelayedRetryMiddleware`'s docstring still says a stopped worker drops a waiting retry (ledgered for the final review).
**Commits:** 1541eab

## 2026-12-13 02:00 — Task 2.17: docs, commit just before .kiq() when the task reads the view's rows [tags: docs, tasks]
**Done:** `docs/taskiq.md`: second example (commit, then `.kiq()` with ids) and the failed-enqueue cost. `docs/models.md` "In FastAPI endpoints": one rule naming both exceptions and both framework functions that commit mid-request. `docs/conventions.md` (two lines) and `template/README.md.jinja` name the exception. DEC-036 amends DEC-010. Docs only; suite 532/527.
**Open state:** Branch `docs/commit-before-kiq`, local, stacked on 2.16.
**Commits:** bddb147

## 2026-12-13 01:45 — Task 2.16: login commits its user lookup before the password hash [tags: auth, core]
**Done:** `auth/utils/auth_backend.py`: `authenticate_user` commits right after the user lookup, so the pooled connection is returned before the password hash; docstring states the session it needs. `auth/tests/test_views.py`: a parametrized transaction test (failed first) with a `released_session` fixture, and an admin-login rollback guard. `docs/models.md` names it beside `refresh_access_token`. DEC-035. Suite 532/527; auth and admin on Postgres 346 passed.
**Open state:** Branch `fix/login-commit-before-hash`, local, stacked on 2.15. Release note: callers of `authenticate_user` need `expire_on_commit=False` and must not call it inside `session.begin()`.
**Commits:** 03d9d5f

## 2026-12-13 01:10 — Task 2.15: email backends return True or raise [tags: core, tasks]
**Done:** `djast/utils/email_backends/smtp.py` logs and re-raises every send failure instead of returning `False`; `djast/tasks.py` drops its duplicate try/except (and the unused logger); `djast/utils/email.py` docstrings and `docs/email.md` state the contract. Tests: three parametrized cases in `test_email.py` (failed first) and a guard in `test_taskiq.py`. DEC-034. Suite 528/523.
**Open state:** Branch `fix/smtp-raise-on-failure`, local, stacked on 2.14. Release note: code checking `if not await send_email(...)` must catch exceptions; custom backends must raise.
**Commits:** 6955a23

## 2026-12-13 00:55 — Task 2.14: console email backend prints the whole HTML body [tags: core]
**Done:** `djast/utils/email_backends/console.py`: the 500-character cut and its "(truncated)" line are gone; the whole HTML body follows the size line. `djast/tests/test_email.py`: one test (failed first). `docs/email.md`: the Console row says development only, links and tokens printed. Suite 525/520.
**Open state:** Branch `fix/console-email-full-body`, local, stacked on 2.13.
**Commits:** be5e679

## 2026-12-13 00:45 — Task 2.13: generated .gitignore anchors directory patterns [tags: template]
**Done:** `template/.gitignore`: 19 bare directory patterns (`lib/`, `dist/`, `build/`, `env/`, `logs`, `out`, ...) now start with `/`, so they match only at the project root and no longer hide an app or SPA folder of that name. A generated project tracks the 21 checked paths and still ignores the 14 checked secrets and build paths. Existing projects: `git status`, check folders that reappear for secrets, commit what belongs. Suite 524/519.
**Open state:** Branch `fix/gitignore-anchor-dirs`, local, stacked on 2.12.
**Commits:** 6a573d3

## 2026-12-13 00:20 — Task 2.12: startapp refuses module-name conflicts [tags: core]
**Done:** `djast/commands/startapp.py`: a name that matches an importable module (stdlib, installed package, a file in `app/`) is refused with the module's path; namespace packages stay allowed; every refusal exits 1. `djast/tests/test_commands.py`: three tests (five cases failed first). `docs/conventions.md`: the naming rule. Suite 524/519.
**Open state:** Branch `fix/startapp-module-name-conflicts`, local, stacked on 2.11.
**Commits:** 89b5671

## 2026-12-13 00:05 — Task 2.11: makemigrations imports every app's models, or stops [tags: core]
**Done:** `djast/utils/discovery.py` `import_app_models()`; called first in `makemigrations.run()`, in `shell.run()` (replaces `discover_apps()`) and in `templates/alembic_env.py` (replaces `load_models()`). `djast/db/models.py`: tables in `<app>/models/<file>.py` take the app prefix. Four tests failed first. `docs/models.md`, `docs/conventions.md`. DEC-033. Scratch check: a broken import makes `makemigrations` and `migrate` exit 1 and write nothing; moving models into a package gives an empty migration. Suite 518/513.
**Open state:** Branch `fix/makemigrations-model-discovery`, local, stacked on 2.10.
**Commits:** 04ec152

## 2026-12-12 23:35 — Task 2.10: get_schema(partial=True); quickstart in the app container [tags: core, docs]
**Done:** `djast/db/models.py`: `get_schema(..., *, partial=False)`; with `partial=True` every field is optional and NOT NULL columns still refuse null. New `djast/tests/test_get_schema.py` (failed first). `module/schemas.py` docstring. `docs/quickstart.md`: `docker compose exec app` on every command, full `urls.py`, cascade, `partial=True`, a step-10 test that creates its author. `docs/models.md`, `docs/conventions.md`, `docs/admin.md`. Quickstart walked in a fresh project: old test failed, new passes in both modes and on Postgres; PATCH null gives 422; deleting an author with posts gives 204. Suite 514/509.
**Open state:** Branch `fix/get-schema-partial`, local, stacked on 2.9.
**Commits:** 52d0941

## 2026-12-12 23:00 — Task 2.9: Manager.get() LIMIT 1; Manager tests collected [tags: core]
**Done:** `djast/tests/model_manager.py` renamed to `test_model_manager.py` (pytest never collected it) and moved to the suite's session, so it follows `TEST_DATABASE_URL`. All 59 existing tests passed on SQLite (both modes) and Postgres; none needed fixing. `djast/db/models.py`: `Manager.get()` adds `LIMIT 1`. Three new tests (the `LIMIT` one failed first). `docs/models.md` `get` and `update_or_create` comments. DEC-032. Suite 513/508; Postgres 513.
**Open state:** Branch `fix/manager-get-limit`, local, stacked on 2.8.
**Commits:** ab00a11

## 2026-12-12 22:40 — Task 2.8: PostgreSQL default constraint names [tags: core]
**Done:** `djast/db/models.py`: `Base.metadata` has a naming convention for `ix`, `uq`, `fk` and `pk` that reproduces PostgreSQL's defaults. New `djast/tests/test_constraint_names.py` (2 tests, failed first). `docs/models.md` "Constraint names" paragraph. DEC-031. On a Postgres database migrated before the change, `makemigrations` produced an empty migration. Suite 451/446; Postgres 451.
**Open state:** Branch `fix/db-constraint-names`, local, stacked on 2.7.
**Commits:** 7e880ee

## 2026-12-12 22:20 — Task 2.7: admin keyboard links and sort buttons [tags: admin]
**Done:** `Sidebar.tsx`, `TopBar.tsx`, `ListScreen.tsx`: sidebar models, the breadcrumb and each record's first cell are `<Link>`s; sort headers wrap a button and carry `aria-sort`; the closed narrow-screen drawer is invisible. `index.css`: `.sidebar-link` transitions only its colours. `build_output/` rebuilt. Browser checks B1-B4 failed on the old bundle and pass now. Rulings: the drawer transition names `translate` (Tailwind v4), not `transform`. Suite 449/444.
**Open state:** Branch `fix/admin-keyboard-links`, local, stacked on 2.6.
**Commits:** 720e564

## 2026-12-12 21:45 — Task 2.6: admin saves NULL for empty nullable fields [tags: admin]
**Done:** `DetailScreen.tsx`: an empty field in a nullable column sends `null`; a nullable yes/no field is a —/Yes/No select; a select keeps an out-of-list stored value and compares options as text. `build_output/` rebuilt. `test_model_defaults.py`: two contract pins, new docstring, module-level import so the file passes alone. `docs/admin.md` defaults paragraph. DEC-030. Browser checks B1-B5 failed on the old bundle and pass now. Suite 449/444.
**Open state:** Branch `fix/admin-empty-nullable-null`, local, stacked on 2.5.
**Commits:** 8ad6c2f

## 2026-12-12 21:15 — Task 2.5: admin shows the server's error message [tags: admin]
**Done:** `admin/frontend/src/api/client.ts` `handleResponse`: a 422 detail list becomes its messages; the raw detail is kept. `DetailScreen.tsx` and `ChangePasswordModal.tsx` show `err.message`; `main.tsx` gains an error boundary with a Reload button. `build_output/` rebuilt. Browser checks (no frontend test runner): weak password, a missing lazy chunk, a 120-character password, a 422 toast; all four failed on the old bundle and pass on the new one. Suite 447/442. Parked in IDEAS: `index.html` has no cache header.
**Open state:** Branch `fix/admin-error-messages`, local, stacked on 2.4.
**Commits:** 5fbcd3d

## 2026-12-12 20:50 — Task 2.4: admin route auth test [tags: admin]
**Done:** `admin/tests/test_views.py`: `_gated_admin_routes()` lists every admin route except config and login (8 today); `test_every_admin_route_refuses_anonymous_and_non_staff_users` checks 401 and 403 on each. It passes on current code; swapping one handler's dependency for `get_current_user` made exactly that case fail. Test-only. Suite 447/442.
**Open state:** Branch `test/admin-route-auth-tests`, local, stacked on 2.3.
**Commits:** fc8799d

## 2026-12-12 20:35 — Task 2.3: admin bulk delete through the session [tags: admin]
**Done:** `admin/utils/crud.py` `bulk_delete_records`: loads the records and deletes each with `session.delete`, so delete listeners and ORM cascades run; one refusal stops the batch. New `admin/tests/test_bulk_delete.py` (3 tests, failed first on SQLite and Postgres). `docs/admin.md` bulk-delete row; `docs/models.md` `delete_all` comment. Suite 439/434.
**Open state:** Branch `fix/admin-bulk-delete-through-session`, local, stacked on 2.2.
**Commits:** f5d103a

## 2026-12-12 20:15 — Task 2.2: admin Enum options as text [tags: admin]
**Done:** `admin/utils/registry.py`: options are sent as text; `_enum_class`; a `before` validator built from `schema_exclude` maps the text back to the Enum member on the write and update schemas. `docs/admin.md`: the Enum paragraph. Tests `test_int_enum_options_are_text_so_the_schema_validates` and `test_an_enum_with_int_values_saves_the_option_text` failed first; suite 436/431.
**Open state:** Branch `fix/admin-enum-options-as-text`, local, stacked on 2.1.
**Commits:** e365b79

## 2026-12-12 20:10 — Task 2.1: admin edits NOT NULL columns with a plain default [tags: admin]
**Done:** `djast/db/models.py`: `ColumnMeta.has_scalar_default`. `admin/utils/registry.py`: a NOT NULL `server_default` column is read-only only without a plain `default=` value. `docs/admin.md`: which fields are read-only. Tests `test_a_server_default_column_with_a_plain_default_is_editable` and `..._saves_what_is_sent` failed first, pass on SQLite and Postgres; suite 434/429 (django/email).
**Open state:** Branch `fix/admin-server-default-editable`, local, stacked on `chore/log-pr-56-merge`.
**Commits:** af842cd

## 2026-12-12 20:04 — Stage 2 full tasks written (2.1-2.31) [tags: workspace, audit]
**Done:** `proto/docs/djast-fix-plan-round-3.md`: full tasks for 2.1-2.31 under the stage-2 table, Review Focus lines 6-10 and the v0.2.0 release notes; the Architecture line records stage 1 merged. Each task names the functions and sections it changes on `master` 8816f29. Two review minors fold into Tasks 2.29 and 2.31 (`proto/IDEAS.md` entry updated).
**Open state:** Branch `chore/log-pr-56-merge` is local, not pushed; it is the base of the stage-2 stack. Before the stage-2 PRs are opened, the owner picks how stacked PRs land on `master`.
**Commits:** 4156ae2

## 2026-12-12 19:50 — Stage 1 merged to master (#43-#56); branches deleted [tags: workspace]
**Done:** #43 merged into `master` (74e2dd2). #44-#55 each merged into the branch below, not `master`: no branch was deleted between merges, so no PR moved its base. #56 brought `fix/prod-migrate-service` into `master` (8816f29). Each leftover merge commit changes no file, and both its parents are in `master`. All 13 stage-1 branches deleted on GitHub and locally.
**Open state:** Stage 2's full tasks are not written yet.
**Commits:** 74e2dd2, 8816f29

## 2026-12-12 19:40 — Stage 1 pushed as stacked PRs #43-#55 [tags: workspace]
**Done:** Pushed the 13 branches and opened PRs as AGTGreg: #43 (`chore/log-pr-42-merge` → `master`), then #44-#55, each based on the branch below (Tasks 1.1, 1.2, 1.4-1.13; #55 also carries the review fix and DEC-029). The first push hung: after the reboot the SSH agent refused to sign until the owner unlocked the key.
**Open state:** The owner merges #43-#55 bottom-up with merge commits, deleting each merged branch so the next PR's base moves to `master`. This entry rides on #55.
**Commits:** none (push and PRs only)

## 2026-12-12 19:30 — Owner's answers to the review; alembic check documented [tags: core, docs, workspace]
**Done:** The owner answered the review's questions and gave the go to push. `docs/production-deployment.md` and `docs/conventions.md`: `migrate` does not compare models with the database, so run `alembic check` in development before committing (DEC-029). Checked on a generated project: exit 0 and "No new upgrade operations detected." when in sync; a column added without a migration makes it exit non-zero and name the `add_column`. `proto/IDEAS.md` entry updated.
**Open state:** The 13 branches (12 stage-1 branches over `chore/log-pr-42-merge`) are about to be pushed and opened as stacked PRs.
**Commits:** 08348f0

## 2026-12-12 02:45 — Suite green after the review fix [tags: core]
**Done:** The full suite run on e5a83d8 (the review fix) finished: django mode 432 passed / 4 skipped, email mode 427 passed / 9 skipped.
**Open state:** All 12 stage-1 branches are local, not pushed.
**Commits:** none

## 2026-12-12 02:35 — Round-3 stage 1 reviewed; one fix; paused by the owner [tags: core, deploy]
**Done:** A fresh reviewer read all 12 stage-1 branches: no critical issue, one important, ten minor. Fixed the important one on `fix/prod-migrate-service`: `djast/commands/migrate.py` exits non-zero when `migrations/versions/` holds no revision file (`test_commands.py`, 2 cases, failed first); `docs/production-deployment.md` says an uncommitted revision is not applied. The 1.13 check now also deploys without migrations: `up` exits 1 and `migrate` names `alembic.ini`. The minor findings are parked in `proto/IDEAS.md`.
**Open state:** The full suite run after e5a83d8 had not finished at the pause: run both modes again before pushing. All 12 branches are local, not pushed; the review's open questions went to the owner in the session.
**Commits:** e5a83d8

## 2026-12-12 02:10 — Round-3 Task 1.13: production compose runs migrations first [tags: deploy]
**Done:** `template/docker-compose.prod.yml` and `docker-compose.dokploy.yml.jinja`: a one-shot `migrate` service; app, worker and scheduler wait for it (`service_completed_successfully`); Dokploy header step 7 rewritten. `docs/production-deployment.md`: step 4, service row. DEC-028. Scratch prod stack (`djast-migrate`): before, `alembic_version` did not exist; after, `up` exit 0 with `alembic_version` at head; a raising migration makes `up` exit 1 with app, worker and scheduler stopped and the error in `logs migrate`; a plain `up -d` re-runs `migrate`. `config -q` passes on both files. Stage 1 is done.
**Open state:** Branch `fix/prod-migrate-service` (stacked on `fix/nginx-upstream-resolve`) is local, not pushed. How Dokploy shows the exited `migrate` service is unverified (no real Dokploy deploy, DEC-023).
**Commits:** 1e12ea6

## 2026-12-12 02:03 — Round-3 Task 1.12: nginx finds a recreated or scaled app [tags: deploy]
**Done:** `template/nginx/nginx.conf` and `nginx.dokploy.conf.jinja`: `resolver 127.0.0.11 valid=10s` and an upstream with `zone app 64k` and `resolve`; both Dockerfiles `FROM nginx:1.30-alpine` (1.30.9). `docs/production-deployment.md`: image tag, Scaling. Scripted check: before, a second app container behind the same alias got 0 of 10 requests; after, 5 of 10. `nginx -t` passes on both confs offline. Scratch prod stack: an app recreated on a new IP answered `/health` through nginx in 4 s; `--scale app=3` gave each replica 10 of 30 requests.
**Open state:** Branch `fix/nginx-upstream-resolve` (stacked on `fix/redis-timeouts`) is local, not pushed.
**Commits:** 52e13e4

## 2026-12-12 01:58 — Worklog times corrected [tags: workspace]
**Done:** The Task 1.11 entry headed 07:10 was written at 01:56. The Task 1.1-1.10 entry headers (01:35 to 06:00) also carry wrong times: their commits ran from 00:48 to 01:46 local. The entries stay as written; `git log` holds the true times.
**Open state:** None.
**Commits:** none

## 2026-12-12 07:10 — Round-3 Task 1.11: every framework Redis client times out [tags: core, tasks]
**Done:** `djast/rate_limit.py` (limiter 0.5 s), `auth/utils/auth_backend.py`, `djast/health.py`, the result backend in `djast/taskiq.py` (1 s); `_BoundedListQueueBroker` bounds `.kiq()` at 2 s (DEC-027, extends DEC-011). URL query parameters override. Tests: new `djast/tests/test_redis_timeouts.py` (5), one each in `test_health.py` and `test_rate_limit_fallback.py` (a stalled Redis; it hung before the change). Docs: `security.md`, `taskiq.md`, `prod.env.example.jinja`. Suite green in both modes (430 and 425 passed).
**Open state:** Branch `fix/redis-timeouts` (stacked on `fix/taskiq-retry-delay`) is local, not pushed.
**Commits:** 4a4c60c

## 2026-12-12 06:00 — Round-3 Task 1.10: task retries wait before they run again [tags: tasks]
**Done:** `template/app/djast/taskiq.py`: `_DelayedRetryMiddleware` sleeps the retry delay in the worker (DEC-026); `_build_broker` uses it. `djast/tests/test_taskiq.py`: `TestRetryDelay` (2 tests, failed first). `docs/taskiq.md`, `docs/conventions.md`, settings comments: no "exponential"; attempts count the first run. On the dev stack's Redis broker a failing task ran 3 times, about 5.8 s then 11 s apart. Suite green in both modes.
**Open state:** Branch `fix/taskiq-retry-delay` (stacked on `fix/oauth-callback-error-redirects`) is local, not pushed.
**Commits:** c1370b3

## 2026-12-12 05:30 — Round-3 Task 1.9: OAuth callback refusals redirect with an error code [tags: auth]
**Done:** `template/app/auth/exceptions.py` (`OAuthError.code`, `.link`), `auth/utils/oauth.py` (a fixed code per refusal; `handle_callback` takes `error`, optional `code`/`state`, logs only RFC 6749 codes), `auth/views.py` (refusal → 302 to the login or link page with `?error=&provider=`). `auth/tests/test_oauth.py`: 14 refusal tests converted, 4 new (failed first). `docs/auth.md` (Callback errors table, JS snippet), `docs/security.md`. DEC-025; DEC-017 and DEC-020 Status updated. Suite green in both modes.
**Open state:** Branch `fix/oauth-callback-error-redirects` (stacked on `fix/admin-attribute-names-single-pk`) is local, not pushed. A generated project's frontend must read `?error=` at both redirect URLs (release note).
**Commits:** 2e29256

## 2026-12-12 04:45 — Round-3 Task 1.8: admin attribute names, single primary key [tags: admin, core]
**Done:** `template/app/djast/db/models.py` `columns_meta()` names columns by attribute (exclude matches either name); `admin/utils/registry.py` `_get_pk_names()` returns attribute names and `_register_entry()` refuses a composite primary key. New `admin/tests/test_renamed_columns.py` and a composite-key test in `test_registry.py` (failed first). `docs/admin.md` updated. Suite green in both modes.
**Open state:** Branch `fix/admin-attribute-names-single-pk` (stacked on `fix/makemigrations-prompts-and-rename-rewrite`) is local, not pushed.
**Commits:** 034078c

## 2026-12-12 04:15 — Round-3 Task 1.7: makemigrations prompts and rename rewrite [tags: core]
**Done:** `template/app/djast/commands/makemigrations.py`: `_ask()` for all prompts (no input → delete the new migration, exit 1); `run()` reviews the file `command.revision()` returns, deletes it on any interruption; table-rename rewrite compiles; byte-to-character columns. New `djast/tests/test_makemigrations.py` (13 tests, failed first). `docs/conventions.md`: scripted runs. Manual: drop-column with no stdin exits 1 and leaves no file; a model rename migrates, downgrades and re-migrates on Postgres and SQLite.
**Open state:** Branch `fix/makemigrations-prompts-and-rename-rewrite` (stacked on `test/auth-regressions`) is local, not pushed.
**Commits:** 79ce4bd

## 2026-12-12 03:35 — Round-3 Task 1.6: auth regression tests [tags: auth]
**Done:** `template/app/auth/tests/test_views.py` (refresh token as bearer, expired access token, change-password revokes old tokens, login resets the failed count), `auth/tests/test_verification.py` (resend cooldown runs the real cooldown), `djast/tests/test_session_dependency.py` (a write then a raise rolls back). Each failed under its mutation; one mutation reworded (ledger ruling). No runtime change.
**Open state:** Branch `test/auth-regressions` (stacked on `fix/sqlite-foreign-keys-and-savepoints`) is local, not pushed.
**Commits:** fb0b374

## 2026-12-12 03:05 — Round-3 Task 1.5: SQLite foreign keys and savepoints [tags: core]
**Done:** `template/app/djast/db/engine.py`: new `prepare_sqlite()` (foreign keys on; `BEGIN` before a savepoint that would open the transaction), used in `djast/database.py` and `conftest.py`, not in `build_engine()` (DEC-024). New `djast/tests/test_sqlite.py` (4 tests, failed first; a mutation of the savepoint listener fails one); the admin missing-record test now runs on SQLite. `docs/models.md`, `docs/testing.md`, `template/README.md.jinja` updated. Suite green on SQLite and Postgres in both modes.
**Open state:** Branch `fix/sqlite-foreign-keys-and-savepoints` (stacked on `fix/test-redis-db`) is local, not pushed.
**Commits:** b360f19

## 2026-12-12 02:30 — Round-3 Task 1.4: the test suite uses its own Redis database [tags: core]
**Done:** `template/app/conftest.py`: `_test_redis_url()` points `REDIS_URL` and `RATE_LIMIT_REDIS_URL` at DB 15 (or `TEST_REDIS_URL`) before `import main`, refuses an app database, and `redis_cleanup` flushes that one URL; header comment no longer names CI (from dropped Task 1.3). New `djast/tests/test_suite_isolation.py` (3 tests, failed first). `docs/testing.md`: new subsection. Suite green in both modes (386 and 381 passed); keys in the dev stack's DB 1 and 2 survive a run.
**Open state:** Branch `fix/test-redis-db` (stacked on `docs/postgres-test-commands`) is local, not pushed.
**Commits:** 512e3f7

## 2026-12-12 02:00 — Round-3 Task 1.2: Postgres test commands, stale testing docs [tags: docs]
**Done:** `docs/testing.md` and `template/README.md.jinja`: the Postgres test commands run inside the container (single quotes), plus an email-mode note; `testing.md` also fixes `new_user_payload(mode, password=...)`, drops the in-memory broker claim and the items URLs' trailing slash. `docs/taskiq.md`, `docs/conventions.md`: drop `InMemoryBroker`/`_reset_broker`; tests keep the `TASKIQ_BROKER_URL` broker. Checked in a scratch project: the old commands fail, the documented ones create `test_db` and the suite passes in both modes.
**Open state:** Branch `docs/postgres-test-commands` (stacked on `fix/make-dev-removes-old-volumes`) is local, not pushed.
**Commits:** 0d93b0e

## 2026-12-12 01:35 — Round-3 Task 1.1: make dev removes old volumes [tags: template, workspace]
**Done:** `Makefile`: `dev` depends on `clean`, which runs `docker compose -f template/docker-compose.yaml -p myproject down -v --remove-orphans` before deleting `/tmp/djast-dev`. `AGENTS.md`, `README.md`, `docs/quickstart.md`, `template/README.md.jinja`: say so, and tell users reusing a folder name to run `docker compose down -v` first. Checked: regenerate removes `myproject_db_data` and `migrate` then succeeds; `make clean` twice exits 0; `myproject_app_volume` and `myproject_postgres_data` stay.
**Open state:** Branch `fix/make-dev-removes-old-volumes` (stacked on `chore/log-pr-42-merge`) is local, not pushed; no PR yet.
**Commits:** 46573d9

## 2026-12-12 01:05 — Round-3 plan: last open detail answered [tags: audit]
**Done:** The owner answered the last open detail of a stage-3 task; it is recorded in the private part. `proto/STATE.md` Waiting on updated.
**Open state:** Task 1.1 waits for the owner's go. Branch `chore/log-pr-42-merge` is local, not pushed.
**Focus:** Owner direction on the round-3 plan that gates the `v0.2.0` tag (DEC-022).
**Commits:** none (record only)

## 2026-12-12 00:55 — Round-3 plan active: owner settled the open questions [tags: audit]
**Done:** Tasks 1.4 and 1.5 and the eight low-rated items stay in; the Dokploy compose and nginx files stay in step with the production files; the main session implements every task, with one fresh review of the whole stack at the end. Plan status set to active; `proto/STATE.md` Next and Waiting on updated.
**Open state:** One detail of a stage-3 task awaits the owner (recorded in the private part); stages 1 and 2 are not blocked. Task 1.1 waits for the owner's go. Branch `chore/log-pr-42-merge` is local, not pushed.
**Focus:** Owner direction on the round-3 plan that gates the `v0.2.0` tag (DEC-022).
**Commits:** bcabd6b

## 2026-12-12 00:40 — Round-3 plan: owner's first answers [tags: audit, deploy]
**Done:** No repo CI for now: Task 1.3 dropped, its comment fix moved to Task 1.4. DEC-023: the real Dokploy deploy no longer gates `v0.2.0`; Milestone Stage D checked off on that basis; the idea of replacing Dokploy with the owner's own deploy scripts parked in `proto/IDEAS.md`. Plan, `proto/STATE.md` (Next, Milestone, Waiting on) updated; the other answers are recorded in the private part.
**Open state:** Still awaiting: assumptions A1 (Tasks 1.4, 1.5) and A2, whether the Dokploy files stay in step or leave the template, one reply on the private part, and the execution method. Branch `chore/log-pr-42-merge` is local, not pushed.
**Focus:** Owner direction on the round-3 plan that gates the `v0.2.0` tag (DEC-022).
**Commits:** af705ed

## 2026-12-12 00:10 — Framework audit: round-3 fix plan written (draft) [tags: audit]
**Done:** One agent ran the cross-group check over the 60 reviewed designs: file overlaps, two designs of one Redis timeout fix merged into one, settings (one proposed setting dropped), PR order. Plan: [djast-fix-plan-round-3.md](docs/djast-fix-plan-round-3.md), full tasks for stage 1 (13 PRs), one line per stage-2 PR (31); the rest stays in the private audit folder. DEC-022: every fix in the plan lands before the `v0.2.0` tag (owner). `proto/STATE.md` Next reordered (plan approval first, the Dokploy deploy after stage 2) and Waiting on updated.
**Open state:** Awaiting the owner's approval, assumptions A1–A3, and the open questions in the private part; no fix started. Branch `chore/log-pr-42-merge` is local, not pushed; its log wording awaits the owner's OK before a push.
**Focus:** Not a round-2 Milestone item; the owner tied the `v0.2.0` tag (Milestone) to this plan (DEC-022).
**Commits:** e975fd5

## 2026-12-11 18:40 — Framework audit: owner answered the report's questions; fix plan half done [tags: audit]
**Done:** The owner accepted the recommendations on all seven questions, adding that some things must stay configurable where that makes sense for a framework. A planning run designed and reviewed a fix for each of the 60 verified findings; the results stay in the private audit folder (`~/Documents/djast-audit/`). `proto/STATE.md` Next item 3 updated.
**Open state:** Paused by the owner for usage limits. Not done: the cross-group check, the written plan, the owner's approval; no fix started. Resume steps: `~/Documents/djast-audit/HANDOFF.md`, update of 18:38. Branch `chore/log-pr-42-merge` is local, not pushed; its log wording awaits the owner's OK before a push.
**Commits:** b0786eb

## 2026-12-11 17:09 — Framework audit: high and medium findings verified; private report written [tags: audit]
**Done:** Merged duplicate findings and verified every high and medium finding against current code, with the owner's rule that dev-friendly defaults are fine for a framework. The verified report and its open questions stay in the private audit folder outside this public repo (`~/Documents/djast-audit/`). The host rebooted mid-session, so the dev instance was regenerated and migrated once for the checkers.
**Open state:** Owner's answers to the report's questions pending; no fix plan yet and no fix started. Low and info findings not verified. The dev instance `/tmp/djast-dev/MyProject` is running on port 8001. This log is on local branch `chore/log-pr-42-merge`, not pushed.
**Commits:** none besides this log

## 2026-12-11 14:31 — Framework audit: all 13 auditors done; interim report kept privately [tags: audit]
**Done:** Ran the three remaining find waves and the coverage step of the framework audit; all 13 auditors finished. The raw results and an interim report stay in the private audit folder outside this public repo (`~/Documents/djast-audit/`), unverified. Removed the previous run's leftover Docker containers, volumes, networks and images and the old `myproject_*` dev volumes, then regenerated the dev instance with `make dev`. STATE Next updated: the owner plans to fix verified audit items before tagging `v0.2.0`.
**Open state:** Duplicate merge and verification not run (owner's go-ahead). The dev instance `/tmp/djast-dev/MyProject` is still running on port 8001 for the audit. Two April volumes (`myproject_app_volume`, `myproject_postgres_data`) left in place: not this stack's. This log is on local branch `chore/log-pr-42-merge`, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-11 11:33 — PRs #41 and #42 merged; merged branches deleted [tags: workspace]
**Done:** Owner merged #41 and #42 (`master` = 40d5ee5, `proto/VERSION` 2.1.0). Checked that each branch was contained in `master` and matched its remote tip, then deleted `chore/log-pr-40-merge` and `chore/proto-update-2.1.0` on GitHub and locally. Only `master` remains on GitHub. STATE updated.
**Open state:** SSH push to GitHub from this machine still fails (see the 11:01 entry); fetch and push went over HTTPS as AGTGreg. This log is on local branch `chore/log-pr-42-merge`, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-11 11:01 — PRs #41 and #42 opened [tags: workspace]
**Done:** Owner asked for the PRs. Pushed `chore/log-pr-40-merge` as #41 (the three log commits) and `chore/proto-update-2.1.0` as #42 (the ProtoFramework v2.1.0 update, built on #41). Pushed over HTTPS with gh's login as AGTGreg: SSH to GitHub stalled at the key exchange, and with a smaller key exchange the SSH agent refused to sign.
**Open state:** #41 and #42 await the owner's merge, #41 first. SSH push from this machine is not working (see Done); the remote still names the SSH alias.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-11 10:39 — ProtoFramework updated to v2.1.0 [tags: workspace]
**Done:** Owner ran proto-update. AGENTS.md: 8 blocks swapped to @2.1.0, `externals-protocol` added at the end, `mirrors-lifecycle` and `connections-protocol` removed (their rules now in `proto/rules/`); text outside the markers unchanged. Added `proto/bin/` (check, start, close), `proto/hooks/pre-commit`, `proto/rules/`; `proto/VERSION` = 2.1.0. Opt-ins, both asked: commit-check on (`core.hooksPath proto/hooks`, local git config only), claude-hooks on (`.claude/settings.json`, committed).
**Open state:** Branch `chore/proto-update-2.1.0`, cut from `chore/log-pr-40-merge` and carrying its three log commits, is not pushed; no PR. The headers of the `proto/` data files still name the old AGENTS.md section titles (owner's cleanup).
**Focus:** Owner request; not a milestone item.
**Commits:** f97d24a

## 2026-12-09 11:50 — Audit can continue from a fresh session [tags: audit]
**Done:** Owner asked that the audit be resumable without this session. Outside the repo, in `~/Documents/djast-audit/continue/`: the audit workflow split into stages, a helper that keeps the audit state in files and prints the next step, and a dry run of every stage (passes). A zero-agent test run through the Workflow tool confirmed a fresh session can launch it from its scratchpad. `HANDOFF.md` now opens with the steps for a fresh session. STATE Next item 3 points there.
**Open state:** Audit about one-sixth done; no report; findings unverified. Leftover `djastaudit-*` Docker stacks still running. Docker network pools on this host are full (owner's call; see the handoff). Logs on local branch `chore/log-pr-40-merge`, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-09 11:27 — Framework audit stopped at the usage limit; handoff written [tags: audit]
**Done:** Owner asked for a deep audit of the framework. A 13-auditor workflow ran on 2026-12-08: 2 auditors finished with 37 raw findings; 10 stopped at the 5-hour usage limit and 1 on an API timeout. Coverage, dedupe, verification, probes and the critic did not run. The results, scans, workflow script and a plan to continue are kept outside this public repo, in the owner's `~/Documents/djast-audit/` (start with `HANDOFF.md`). Added the `audit` worklog tag (AGENTS.md); STATE points to the handoff.
**Open state:** The audit is about one-sixth done and has no report; every finding is unverified. Leftover `djastaudit-*` Docker test stacks are still running (teardown commands in the handoff). This log is on local branch `chore/log-pr-40-merge`, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-08 20:00 — PR #40 merged; merged branches deleted [tags: workspace]
**Done:** Owner merged #40 (`master` = cf31773); all of #34–#40 are in `master`. Checked each branch was contained in `master` and matched its remote tip, then deleted the seven remote branches and the eight local ones (including `chore/log-pr-33-merge`). Only `master` remains. STATE updated.
**Open state:** This log is on local branch `chore/log-pr-40-merge`, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log (merges done on GitHub)

## 2026-12-08 19:52 — PRs #34–#39 merged [tags: workspace]
**Done:** Owner merged #34–#39 into `master` (23c69d7); #39's merge includes the linking setting (51bfd04). #40 is still open and merges cleanly. STATE updated.
**Open state:** PR #40 awaits the owner's merge. Merged remote branches not deleted (not asked this time).
**Focus:** Owner request; not a milestone item.
**Commits:** none (merges done on GitHub)

## 2026-12-08 19:40 — Verified-address rule for linking is a setting [tags: auth, docs]
**Done:** Owner's proposal (DEC-021; DEC-018 status updated). `djast/settings.py.jinja`: `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL: bool = True`, with a comment on the risk; `auth/utils/oauth.py` `ensure_can_link` skips the check when false. `prod.env.example.jinja`, `docs/auth.md` (link section, settings table), `docs/security.md` checklist. Test: with the setting false an unverified user links (RED then GREEN); the default is covered by the existing refusal tests; checked that `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false` in the environment turns it off. Committed on `feat/oauth-link` (PR #39, pushed, body updated) and merged into `fix/oauth-login-browser-check` (docs conflict kept both sentences; merge, not rebase, so logged hashes stay valid). Full suite: #39 SQLite 380/375, Postgres 381/376; #40 SQLite 383/378, Postgres 384/379 (django/email), 0 failed.
**Open state:** PRs #34–#40 await the owner's merge, in order.
**Focus:** Owner request; not a milestone item.
**Commits:** 51bfd04, c6724ab

## 2026-12-08 19:05 — Seven branches pushed as PRs #34–#40; DEC-018 confirmed [tags: workspace, auth, docs]
**Done:** Owner confirmed DEC-018 (linking needs a verified address) and asked for its downsides. Main one: with the default `EMAIL_VERIFICATION="none"`, signup leaves the address unverified and sends no email, so password users must verify first (resend-verification or a password reset); a project that cannot send email leaves them unable to link. `docs/auth.md` now says so (51bdaa5). Pushed the seven branches as AGTGreg and opened PRs against `master`, to merge in order: #34 project name, #35 react-router, #36 admin answers, #37 admin defaults, #38 form defaults, #39 link flow, #40 sign-in browser check. All mergeable. PR bodies set through the REST API (`gh pr edit` fails on the classic Projects deprecation).
**Open state:** PRs #34–#40 await the owner's merge, in order.
**Focus:** Owner request; not a milestone item.
**Commits:** 51bdaa5

## 2026-12-08 18:47 — Every OAuth sign-in finishes in the browser that started it [tags: auth, docs]
**Done:** Owner approved the fix (DEC-020). `auth/views.py`: `GET /oauth/{provider}/authorize` sets the state in an `oauth_state` cookie; the link start uses the same cookie (was `oauth_link_state`, DEC-017). `auth/utils/oauth.py`: `_same_browser` check in `handle_callback` for both flows (`state_cookie` argument), and the one-time code keeps the state so `consume_oauth_code` refuses another browser; the exchange clears the cookie. Tests (RED then GREEN): authorize cookie, callback from another browser, code from another browser; test helper `_store_oauth_state(..., browser=)` gives the test client the cookie. Chromium: a cross-site return in the same browser passes, a fresh browser is refused. `docs/auth.md` login flow (step 7 now a `fetch` example), `docs/security.md`. Full suite on a fresh `make dev`: SQLite 382/377, Postgres 383/378 passed (django/email), 0 failed.
**Open state:** Branch `fix/oauth-login-browser-check` (on `feat/oauth-link`), local, not pushed. The code exchange's cookie check is covered by tests only, not in a browser (needs a real provider).
**Focus:** Owner request; not a milestone item.
**Commits:** 3686196

## 2026-12-08 18:31 — Linking asks for the password [tags: auth, docs]
**Done:** Owner's decision (DEC-019). `auth/views.py` `oauth_link_start`: a user with a password must send it in the body (`OAuthLinkRequest`, `auth/schemas.py`); missing or wrong → 400, no cookie. Provider-only users link without one (owner chose option a). Rate limit switched to `AUTH_RATE_LIMIT_CHANGE_PASSWORD`. Tests in `auth/tests/test_oauth.py`: password asked (RED then GREEN), provider-only user links without one; link calls in tests now send the password. `docs/auth.md` link section and example updated. OAuth tests: 59 passed (django), 58 + 1 skipped (email); full suite runs with the next branch.
**Open state:** Branch `feat/oauth-link`, local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** 0b80ee8

## 2026-12-08 17:56 — Linking needs a verified address; docs and test helper fixed [tags: auth, docs]
**Done:** From a fresh review of the link flow. `auth/utils/oauth.py` `ensure_can_link`: a user with an unverified address cannot link; called by `POST /oauth/{provider}/link` (400, no cookie) and by `link_oauth_account` in the callback. `auth/views.py`: an unknown provider answers 404 before that check. Tests in `auth/tests/test_oauth.py` (RED then GREEN; the callback test also failed with the check removed): verified-address rule at start and callback, cookie attributes, a wrong cookie, an account with no address row. The test cookie helper used domain `test`, which httpx never sends; now `test.local`. `docs/auth.md`, `docs/security.md`: link rules, provider email requirement, `OAUTH_LINK_REDIRECT_URL` in the checklist. DEC-018 recorded; OpenViking djast traps §12 added. Full suite on a fresh `make dev`: SQLite 377/372, Postgres 378/373 passed (django/email), 0 failed.
**Open state:** DEC-018 awaits the owner's confirmation. Branch `feat/oauth-link` local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** 9c8c723

## 2026-12-08 17:39 — Social login never links automatically; link flow for logged-in users [tags: auth, docs]
**Done:** Owner chose "replace" for the parked "connect a provider" item (DEC-017, replaces DEC-013's linking rule). `auth/utils/oauth.py`: the callback answers 400 when an account already holds the email; `get_authorization_url` stores `provider:user_id` for a link; the callback requires the `oauth_link_state` cookie to equal the state (compared as bytes), links via `link_oauth_account`, issues no tokens. `auth/views.py`: `POST /oauth/{provider}/link`, `GET /oauth/links`, redirect to new `OAUTH_LINK_REDIRECT_URL` (`settings.py.jinja`, `prod.env.example.jinja`). Tests RED then GREEN; browser check in Chromium of the cookie (same browser passes, fresh context refused). Docs: `auth.md`, `security.md`, `conventions.md`. IDEAS entry removed.
**Open state:** Branch `feat/oauth-link` (on `fix/admin-form-defaults`), local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** 0429b3e, e1ebf08

## 2026-12-08 17:24 — Admin new-record form prefills column defaults [tags: admin]
**Done:** Owner asked to fix the parked item. `admin/frontend/src/components/screens/DetailScreen.tsx`: a new record starts from `field.default` (already sent by the schema API; `SchemaField` in `api/admin.ts` now declares it); `build_output/` rebuilt. Browser check: new user shows `is_active` checked, new email address `primary` checked, a user saved from the form is active, existing records unchanged. No frontend test runner exists, so the browser check is the test (before: `is_active` unchecked, seen 16:57). IDEAS entry removed.
**Open state:** Branch `fix/admin-form-defaults` (on `fix/admin-callable-defaults`), local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** f7e6df7

## 2026-12-08 17:06 — Admin defaults docs corrected; real unique clash test [tags: admin, docs]
**Done:** `docs/admin.md`: the nullable-column sentence claimed an empty field saves `None`; empty text saves `""`, so it now says only that the default is not applied (2e04280). `admin/tests/test_views.py`: a real duplicate user through the admin answers 409, both auth modes on SQLite and Postgres; it pins the unique path of the 16:45 fix against real driver errors. Written after the code, so not a RED test. It is on `fix/admin-callable-defaults`, not `fix/admin-error-answers`, so the hashes already logged stay valid.
**Open state:** Four local branches, not pushed (see STATE).
**Focus:** Owner request; not a milestone item.
**Commits:** 2e04280, 018a4eb

## 2026-12-08 16:57 — Admin applies column defaults to blank fields on create [tags: admin, docs]
**Done:** `admin/utils/registry.py`: admin write/update schemas make every NOT NULL column with a default optional (type and constraints kept); `admin/utils/crud.py` `create_record` drops a blank value (null; '' outside JSON) for those fields so the model default applies. Covers callable defaults (the parked item) and scalar defaults on number fields (same cause). Update unchanged; `get_schema` and `FieldMeta.required` untouched (an existing test pins `required` = cannot be empty). New `admin/tests/test_model_defaults.py`, RED then GREEN. `docs/admin.md` rule added. Full suite on a fresh `make dev`: SQLite 361/356, Postgres 362/357 passed (django/email), 0 failed. IDEAS: entry replaced by "form does not prefill defaults" (browser-confirmed: new user shows `is_active` unchecked).
**Open state:** Branch `fix/admin-callable-defaults` (on `fix/admin-error-answers`), local, not pushed. Not checked in a browser: no built-in model has an editable NOT NULL column with a callable default.
**Focus:** Owner request; not a milestone item.
**Commits:** c353ad2

## 2026-12-08 16:45 — Two misleading admin answers fixed [tags: admin]
**Done:** `admin/utils/crud.py` `admin_set_password`: an id that cannot be cast now answers 404, not 200. `admin/views.py` `_handle_write_errors`: on create and update the driver error code picks the answer: missing foreign-key target → 400 "A record this one refers to does not exist.", unique → 409 as before, other constraints → 400 "The database refused these values."; delete unchanged. Tests in `admin/tests/test_views.py`, RED then GREEN, including a real foreign-key refusal on Postgres. Full suite: SQLite 355/350, Postgres 356/351 passed (django/email), 0 failed. IDEAS entry removed.
**Open state:** Branch `fix/admin-error-answers` (on `fix/admin-react-router`), local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** a4552b7

## 2026-12-08 16:36 — Admin frontend react-router bumped to 7.18.7 [tags: admin]
**Done:** `npm audit fix --omit=dev` in `template/app/admin/frontend/`: `react-router` and `react-router-dom` 7.13.1 → 7.18.7 (`set-cookie-parser` 2.7.2 → 2.7.3); `package.json` floor `^7.18.7`; `build_output/` rebuilt. Production audit now 0 vulnerabilities. Browser check on a generated instance: login, lists, detail, deep-link reload, back, create → list redirect; no page errors. IDEAS entry removed.
**Open state:** Branch `fix/admin-react-router` (on `fix/project-name-check`), local, not pushed. Not checked in the browser: the JSON editor (no built-in model has a JSON column; its file is served, 200).
**Focus:** Owner request; not a milestone item.
**Commits:** 7e7dd71

## 2026-12-08 16:31 — Project name validated in copier.yml [tags: template]
**Done:** `copier.yml` `project_name` validator: letters, digits, spaces, `-`, `_`, starting with a letter or digit. The parked failures (quote in the secrets command, `---` rendering no files) were already gone with DEC-016, but `My "Best" App` still generated a `settings.py` that does not parse and `Tom's Blog` put an apostrophe in the prod database user. Checked: four bad names refused, three good names generate. README prompt row updated; IDEAS entry removed.
**Open state:** Branch `fix/project-name-check` (on `chore/log-pr-33-merge`), local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** 92af0ad

## 2026-12-08 16:16 — PRs #29–#33 merged; merged branches deleted [tags: workspace]
**Done:** Owner merged #29 (PR #28 merge log), #30 (OAuth username docs), #31 (OAuth tests), #32 (refresh race), #33 (`copier update`, DEC-016); `master` = 474a532. Owner asked to clean up: deleted `chore/log-pr-28-merge`, `docs/oauth-username-example`, `test/oauth-provider-email`, `fix/refresh-race` and `feat/copier-update` on GitHub and locally, each checked as fully in `origin/master` first. Only `master` remains. STATE updated.
**Open state:** This entry sits on local branch `chore/log-pr-33-merge`, not pushed; it rides along with the next PR. Until `v0.2.0` is tagged, `master`'s docs describe the new layout while `copier copy` builds `v0.1.0`. OpenViking `djast/djast-framework-traps.md` §1 still describes the old layout: refresh at the tag.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-08 16:12 — Four branches pushed as PRs #30–#33 [tags: workspace]
**Done:** Owner asked to push and open the PRs. Pushed `chore/log-pr-28-merge`, `docs/oauth-username-example`, `test/oauth-provider-email`, `fix/refresh-race` and `feat/copier-update` as AGTGreg. PRs, all against `master`, to merge in order: #30 docs example (carries the PR #28 merge log), #31 OAuth tests, #32 refresh race, #33 `copier update` (DEC-016). Not stacked bases: merged branches are not auto-deleted, so a stacked base could take a merge meant for `master`. STATE updated.
**Open state:** Awaiting the owner's merges; #33 just before tagging `v0.2.0`. This entry rides on `feat/copier-update` (#33).
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-08 16:02 — Generated projects can run `copier update` (DEC-016) [tags: template, docs]
**Done:** Owner chose to drop the `MyProject/` level. `{{ project_pascal }}/` → `template/` (`_subdirectory`), answers file template added, root `_exclude` entries removed, `_tasks` path and `make dev` (still `/tmp/djast-dev/MyProject`) updated. A real update test found `copier update` regenerated `dev.env` secrets; fixed by rendering `dev.env.example` and creating `dev.env` only when missing. Retest: `dev.env` unchanged, new setting in the example, framework change merged, local edit kept. Same generated files as before plus `.copier-answers.yml`; suite 344/339 SQLite. Docs, AGENTS.md, architecture, DEC-016 (DEC-002/009 status). OpenViking `djast/template-and-framework-maintenance.md` §1 gained the lesson.
**Open state:** Branch `feat/copier-update` (on `fix/refresh-race`), local, not pushed. Not run: Postgres suite on this branch (app code unchanged since `fix/refresh-race`, which passed it). OpenViking `djast/djast-framework-traps.md` §1 still describes the old layout: refresh when `v0.2.0` is tagged.
**Focus:** Owner request; not a milestone item. Changes the layout the pending Dokploy deploy must use.
**Commits:** 8c48c31, d04f1e0, 4c52027

## 2026-12-08 15:37 — Refresh race fixed: the losing request gets the winner's token [tags: auth]
**Done:** `auth/utils/auth_backend.py` `refresh_access_token`: after a 0-row consume UPDATE, the re-read is `session.get(RefreshToken, id, populate_existing=True)`; the plain query returned the session's stale copy, so the second of two racing refreshes got 401 (DEC-012 follow-up). New `test_refresh_race_loser_gets_the_winners_replacement` (`auth/tests/test_views.py`): two sessions in a fixed order, no timing. Failed on the old code on SQLite and PostgreSQL (`auth_backend.py:832`). Full suite: 344 passed (django), 339 (email), on SQLite and PostgreSQL. IDEAS entry removed.
**Open state:** Branch `fix/refresh-race` (on `test/oauth-provider-email`), local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** 726423f

## 2026-12-08 15:24 — Two OAuth provider email tests [tags: auth]
**Done:** `auth/tests/test_oauth.py`: `test_google_verified_flag_sent_as_text_is_accepted` and `test_github_prefers_the_primary_verified_address` (primary listed second on purpose). Both deferred from the PR #27 review. Each fails with its rule removed from `oauth.py` (checked on the generated copy, restored). OAuth file: 42 passed (django), 41 + 1 skipped (email), SQLite.
**Open state:** Branch `test/oauth-provider-email` (on `docs/oauth-username-example`), local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** 26eeea6

## 2026-12-08 15:24 — OAuth username docs example fixed; empty .git idea closed [tags: docs, template]
**Done:** `docs/auth.md` "Username generation" now says the suffix is always `_` plus 8 hex characters (`_generate_username`), not a numeric suffix when taken. `proto/IDEAS.md`: removed that entry, and the empty `.git/` entry: 3871b44 already fixed it on `master` (worklog 2026-12-03 20:40); a fresh `make dev` today has no `.git` folder. `v0.1.0` still ships the empty folder.
**Open state:** Branch `docs/oauth-username-example` (on `chore/log-pr-28-merge`), local, not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** 012e6c8

## 2026-12-07 17:39 — PR #28 merged; merged branches deleted [tags: workspace]
**Done:** Owner merged PR #28 (ad4378b, DEC-015). Owner asked to clean up: deleted the merged branches `docs/move-to-root` and `fix/oauth-linking-email-case` on GitHub, and `docs/move-to-root` and `chore/log-pr-26-merge` locally; each was checked as fully in `origin/master` first. Only `master` remains.
**Open state:** This entry sits on local branch `chore/log-pr-28-merge`, not pushed; it rides along with the next PR.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-07 17:33 — Docs move pushed as PR #28 [tags: docs, workspace]
**Done:** Owner said push and open the PR. Branch `docs/move-to-root` pushed (first try failed on a dropped SSH connection; retry succeeded), PR #28 opened to `master` (DEC-015). A pinned docs link from the test project now answers 200.
**Open state:** PR #28 awaiting the owner's merge.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-07 16:16 — Djast's user documentation moved to the repo root [tags: docs, template]
**Done:** Owner merged PR #27 (e58e423). Then, owner's approved plan: `{{ project_pascal }}/docs/` and `quickstart.md` moved to root `docs/`, with a new index `docs/README.md` (DEC-015, replaces DEC-006's docs rule). `README.md.jinja` links each page at the generating commit (`_copier_conf.vcs_ref_hash`, else `master`) and adds "Rules that matter most". Root `README.md`, `AGENTS.md`, `copier.yml` comments, four code comments, `proto/context/architecture.md` and the OpenViking lessons follow the new paths. Checked: a fresh `make dev` project has no `docs/` or `quickstart.md`, its links carry the hash, 58 relative links resolve, the link format answers 200 on a pushed commit; suite green on SQLite, both modes (django 341/4, email 336/9).
**Open state:** Branch `docs/move-to-root` not pushed: waiting on the owner's go. A project generated from it has 404 doc links until the commit is on GitHub.
**Focus:** Owner request; not a milestone item.
**Commits:** 9eff002

## 2026-12-07 15:56 — Social login linking fix pushed as PR #27 [tags: auth, workspace]
**Done:** Owner said go to publish. Branch `fix/oauth-linking-email-case` pushed, PR #27 opened to `master` (DEC-013, DEC-014). The PR body carries the release notes: the hand-port list for `v0.1.0` projects and the lowercase SQL, with the SQLite `lower()` caveat. Plan Task 4 Step 7 ticked.
**Open state:** PR #27 awaiting the owner's merge, before `v0.2.0` is tagged.
**Focus:** Owner request; not a milestone item.
**Commits:** none besides this log

## 2026-12-07 15:35 — Signup: a taken email answers 400 [tags: auth]
**Done:** Owner said fix it on this branch. `app/auth/utils/auth_backend.py` → `create_user` also refuses an email that already has an `EmailAddress` row (lowercased), with the usual "This user already exists." `auth/tests/test_views.py` → `test_signup_rejects_an_email_another_account_has`, exact and upper-case spelling, both modes. It failed first in django mode (500, both spellings). Full suite green on SQLite and Postgres, both modes (django 341/4, email 336/9).
**Open state:** Branch `fix/oauth-linking-email-case` still not pushed: waiting on the owner's go.
**Focus:** Owner request; not a milestone item.
**Commits:** c0c463d

