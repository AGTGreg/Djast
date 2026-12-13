# Worklog — session handoff

Protocol: `AGENTS.md` → "WORKLOG.md protocol" (write moments, exact entry format, tags, rotation). Newest entry first, under the `---`.

---

## 2026-12-13 18:19 — v0.3.0 released [tags: workspace]
**Done:** The owner merged #95 (`9c8ea1b`); the remote release branch was deleted. Tagged `v0.3.0` on `9c8ea1b` and pushed. `copier copy gh:AGTGreg/Djast` now generates `v0.3.0` (`_commit: v0.3.0`, checked) and carries `OAUTH_AUTO_LINK_VERIFIED_EMAIL=true`. Constraints refreshed on a no-cache build; suite 600/4 and 595/9 passed (django/email). Local release branch deleted.
**Open state:** Owner chooses the next Milestone. The database driver error log stays parked.
**Commits:** 9c8ea1b

## 2026-12-13 17:12 — Verified-email OAuth auto-linking ready [tags: auth, docs, workspace]
**Done:** Branch `feat/oauth-auto-link-verified-email`: `OAUTH_AUTO_LINK_VERIFIED_EMAIL` (default on) joins an existing account only when the provider is authoritative, the provider reports the address verified, the account has that address verified, it is active, and it has no other identity on that provider. Every other case keeps the manual flow. Tests cover all conditions, the opt-out, closed signup and the manual setting; docs and the env example updated; DEC-050.
**Open state:** PR not opened (`gh` is not authenticated); compare URL https://github.com/AGTGreg/Djast/pull/new/feat/oauth-auto-link-verified-email. A fresh review subagent failed with insufficient balance; a self-review fixed a stale docstring (`4407aa6`). Full suite on a fresh instance: SQLite/Postgres, both modes, 600/4 and 595/9 passed. `v0.3.0` not tagged.
**Commits:** fd6a074, 91dd55a, c93f92b, 4407aa6

## 2026-12-13 16:12 — OAuth auto-link plan written [tags: auth, workspace]
**Done:** The owner approved verified-email auto-linking and the default on. `proto/docs/djast-feature-plan-oauth-auto-link.md` plans the setting, the six safe conditions, the refusal tests, docs, a fresh review before the full suite, and the records. STATE carries the new `v0.3.0` Milestone.
**Open state:** Implementation starts on `feat/oauth-auto-link-verified-email`; no code changed yet.
**Commits:** f3eb2f6

## 2026-12-13 15:50 — #93 merged; branches cleaned [tags: workspace]
**Done:** The owner merged #93 into `master` (`f8e1318`). GitHub auto-deleted the remote `fix/v0.2.1-security-minors`; the local branch is deleted; only `master` remains. `v0.2.1` is not tagged.
**Open state:** Owner decides whether to tag `v0.2.1` (PATCH). The database driver error log stays parked.
**Commits:** f8e1318

## 2026-12-13 15:40 — Fresh review: taskiq email log fixed [tags: auth, docs]
**Done:** The fresh whole-branch review found the taskiq worker re-raised the SMTP error, so the worker log could quote the recipient and `docs/email.md`'s "never" was false. `tasks.py` now logs type and frames and raises `RuntimeError("Email send failed.") from None`; `test_taskiq.py` covers it. Tightened the resend user-id assertion and the read-only Enum options assertion; docs qualify the 503 as direct-send only.
**Open state:** PR still not open (`gh` is not authenticated); branch pushed with the fixes. Final full suite: SQLite and Postgres, both modes, 594/4 and 589/9 passed.
**Commits:** b3afac0

## 2026-12-13 13:55 — v0.2.1 security minors ready on one branch [tags: auth, admin, docs, workspace]
**Done:** Branch `fix/v0.2.1-security-minors` carries five fixes: `log_exception` keeps SMTP text and the recipient out of logs (DEC-048); the OAuth callback caps `error` at 64; a failed verification resend answers 503 with CORS (DEC-049); three review tests cover bulk-delete survival, staff flag values and a read-only Enum; the docs and CSRF docstring are updated. The database driver error log stays parked.
**Open state:** Branch pushed; the GitHub PR is not opened (`gh` is not installed/authenticated on this machine after the restart). PR link: https://github.com/AGTGreg/Djast/pull/new/fix/v0.2.1-security-minors. `v0.2.1` not tagged.
**Commits:** 121d997, 1c1f4a2, 603be70, 928f8f6, aa9fc70

## 2026-12-13 12:52 — Plan narrowed to five findings [tags: workspace]
**Done:** The owner skipped finding 2 (database driver error log); `proto/docs/djast-fix-plan-v0.2.1.md` now plans the five kept findings, and the database entry stays in `IDEAS.md`. STATE now carries the approved v0.2.1 Milestone.
**Open state:** Implementation starts on `fix/v0.2.1-security-minors`; no code changed yet.
**Focus:** Planning only; the Milestone is set, implementation is next.
**Commits:** 29ce8c5

## 2026-12-13 12:46 — v0.2.1 security-minors plan written [tags: workspace]
**Done:** `proto/docs/djast-fix-plan-v0.2.1.md` plans the six parked findings (SMTP log, database driver text, OAuth callback cap, verification-resend 503, three test gaps, documentation) on branch `fix/v0.2.1-security-minors`; STATE Next points to the review.
**Open state:** Awaiting the owner's plan review; no code changed.
**Focus:** Planning only; the Milestone is not set until the owner approves.
**Commits:** 7e55399

## 2026-12-13 03:47 — v0.2.0 released [tags: workspace]
**Done:** The owner merged #90 (round-3 records) and #91 (release notes) into `master` (fcf1b81; its tree matches the release branch head 4f43b58), and GitHub deleted both branches. Tagged `v0.2.0` on fcf1b81 and pushed the tag. `copier copy gh:AGTGreg/Djast` now generates `v0.2.0` straight into the destination folder (`_commit: v0.2.0`, checked). The round-2 Milestone is complete; STATE updated. The next Milestone and the `IDEAS.md` sweep went to the owner as a proposal.
**Open state:** The owner's choice of the next Milestone. The owner's own project still needs the `v0.2.0` changes.
**Commits:** fcf1b81

## 2026-12-13 03:35 — v0.2.0 release PR: constraints checked, release notes [tags: workspace]
**Done:** Branch `release/v0.2.0`, stacked on the stage-3 log branch (DEC-039). Refreshed `template/app/constraints.txt` per DEC-038: emptied it, generated a project, built it with `--no-cache` and ran the full suite in both modes (586 and 581 passed). The freeze matches the committed file exactly, so the file is unchanged. The build ran in its own compose project and port, because the shared `/tmp/djast-dev` instance is running. Added the stage-3 lines to the release notes in `proto/docs/djast-fix-plan-round-3.md`.
**Open state:** The log PR and this PR are not merged; tag `v0.2.0` after both merge, then record the release.
**Commits:** 8f5c5aa

## 2026-12-13 03:29 — Round-3 stage 3 merged (ddd96bf) [tags: auth, admin, deploy, docs, audit]
**Done:** Stage 3 merged into `master` as ddd96bf (nine branches, one merge). nginx forwards only the client address it sees (real_ip recipes in `docs/production-deployment.md`); `/media/` gets `Content-Security-Policy: sandbox` and both file locations repeat the security headers (DEC-046); production Redis uses `noeviction` (DEC-040); a login name longer than its column is refused before Redis; `/token` and `/admin/login/` refuse cross-site posts (DEC-041); social login obeys `ALLOW_SIGNUP` (DEC-042); a password reset goes only to the current address and removes linked providers (DEC-043, DEC-044); only superusers change admin records (DEC-045). The owner closed the advisory unpublished (DEC-047). The 33 merged stage-2 branches are deleted. Checked: full suite in both modes on SQLite and Postgres (586 and 581 passed), nginx container checks, Chrome checks of `/media/` and admin login, one whole-branch review; its fixes are in, its minors are parked in `IDEAS.md`.
**Open state:** `v0.2.0` not tagged: the release PR (constraints refresh, release notes) is next. The owner's own project still needs these changes. The advisory's temporary private fork still exists; deleting it is the owner's call.
**Commits:** ddd96bf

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

