# Worklog — session handoff

Protocol: `AGENTS.md` → "WORKLOG.md protocol" (write moments, exact entry format, tags, rotation). Newest entry first, under the `---`.

---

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

## 2026-12-07 15:16 — Docs: accounts without an email record [tags: auth, docs]
**Done:** Owner request. `docs/auth.md` → "Account linking": two cases never link (a provider that doesn't vouch for the address; an account with no `EmailAddress` record, as `createsuperuser` and the admin make), what resend and forgot-password do for the latter, and the fix (add a verified `EmailAddress` row in the admin). `docs/admin.md`: one line after `createsuperuser` pointing there. Admin create route checked in code (`docs/admin.md` routes, `ModelAdmin` has no create switch), not tried live.
**Open state:** Branch `fix/oauth-linking-email-case` still not pushed: waiting on the owner's go. Owner asked whether to fix the django-mode signup 500; answer pending their decision.
**Focus:** Owner request; not a milestone item.
**Commits:** 5e4a810

## 2026-12-07 15:01 — Social login linking and email case: implemented [tags: auth, docs]
**Done:** Plan `proto/docs/fix-oauth-linking-email-case.md` executed inline. Emails lowercased on every write and lookup (`auth/models.py`, `auth_backend.py`, `views.py`); login normalizes once, so the lockout counts all spellings together. `auth/utils/oauth.py`: GitHub uses only verified addresses; a new identity needs Google's `email_verified`; linking to an existing account needs an authoritative provider and a verified address (DEC-013). After the whole-branch review the owner decided DEC-014: no new account for an address the provider doesn't vouch for, and a completed reset verifies the address (`views.py`). Docs: `docs/auth.md`, `docs/security.md`. OpenViking lesson `web/jwt-auth-for-api-backends.md` corrected. Checked: each new test failed first. Full suite green on SQLite and Postgres, both modes (django 339/4, email 334/9). Live HTTP check: mixed-case login 200, signup in another case 400, reset mail sent to the lowercase address.
**Open state:** Branch not pushed: waiting on the owner's go to publish (the PR names the weakness). Deferred review minors: listed in the final message to the owner, not recorded here.
**Focus:** Owner request (audit fix); not a milestone item.
**Commits:** ac0f730, 00d1a44, 911e895, 9bd4c71, 85a9d33, 8c1304f, 0939d83

## 2026-12-07 13:41 — Plan: social login linking and email case [tags: auth]
**Done:** Owner chose approach A (link only when it's safe) from three options. Plan written: `proto/docs/fix-oauth-linking-email-case.md` (4 tasks: lowercase emails; trust only what the provider vouches for; link only when both sides prove the address; docs, DEC-013, release notes). Sources: OIDC Core §5.7, USENIX Security 2022 pre-hijacking paper, Google's ID-token guide, GitHub emails API, allauth's email-case docs.
**Open state:** Branch `fix/oauth-linking-email-case` (from `chore/log-pr-26-merge`), local, not pushed. Waiting on the owner's review of the plan and choice of execution method. DEC-013 is proposed in the plan, not yet recorded.
**Focus:** Owner request (audit fix); not a milestone item.
**Commits:** ecbb716

## 2026-12-07 13:07 — PR #26 merged; branch deleted [tags: workspace, auth]
**Done:** Owner merged PR #26 (bc14bd7): the refresh-token reuse fix (DEC-012) is on `master` and ships with `v0.2.0`. Checked the branch was fully in `master`, then deleted `fix/refresh-reuse-revocation` locally and on origin. STATE updated.
**Open state:** This entry is on `chore/log-pr-26-merge`, not pushed; it rides with the next PR. Real Dokploy deploy and `v0.2.0` tag still open.
**Focus:** Repo process after an owner request; not a milestone item.
**Commits:** none besides this log (merge bc14bd7 by owner)

## 2026-12-07 13:01 — Refresh-token reuse: Redis-down note, pushed as PR #26 [tags: auth, docs]
**Done:** Owner decided the docs state the Redis-down case. `docs/auth.md` and `docs/security.md` (replay sections): if Redis is down at the replay, the refresh tokens are still revoked, the client gets a 500, the error is logged, and issued access tokens stay valid until they expire (`ACCESS_TOKEN_EXPIRE_MINUTES`, 30 by default). Owner said go to publish: branch pushed, PR #26 opened to `master` (DEC-012).
**Open state:** PR #26 awaiting the owner's merge, before `v0.2.0` is tagged. Projects generated from `v0.1.0` must port the change by hand.
**Focus:** Owner request (audit fix); not a milestone item.
**Commits:** e235436

## 2026-12-07 12:57 — Refresh-token reuse: logging, access-token test, grace 0 docs [tags: auth, docs]
**Done:** Owner's follow-ups to DEC-012, on the same branch. `app/auth/utils/auth_backend.py`: a replay logs a warning with the user id; a failed access-token blacklist logs an error with the exception type only and still answers 500; the user id is kept in a local before the commit. `auth/tests/test_views.py`: the reuse test now checks both devices' access tokens get 401 and another user's still gets 200, and both reuse tests check the log lines. `docs/auth.md`, `docs/security.md`, `settings.py.jinja`: a grace period of 0 makes any second use revoke every session. Plan checkboxes ticked, except Task 2 Step 6 (push). Checked: the log asserts failed first; removing the blacklist call made the access-token assert fail (200); suite green on SQLite and Postgres, both modes (django 318/1, email 310/9).
**Open state:** Branch `fix/refresh-reuse-revocation` still not pushed: waiting on the owner's go to publish.
**Focus:** Owner request (audit fix follow-ups); not a milestone item.
**Commits:** b855d52

## 2026-12-07 11:40 — Refresh-token reuse: the revocation now survives the 401 [tags: auth, docs]
**Done:** `app/auth/utils/auth_backend.py`: on reuse of a rotated refresh token after the grace window, the user's refresh tokens are revoked, the session is committed, then Redis blacklists the access tokens, then 401 (DEC-012). Before, the request rollback undid the revocation and the active token kept refreshing. Bulk revoke extracted to `_revoke_user_refresh_tokens`. `auth/tests/test_views.py`: `real_session_client` fixture (real session, sees rollbacks); two new tests (a replay revokes every refresh token of that user and nobody else's; the revocation survives a Redis failure); the misnamed grace test renamed. `docs/models.md` and `docs/conventions.md` name the exception to "never commit". Plan: `proto/docs/fix-refresh-reuse-revocation.md`. Checked: both new tests failed first; suite green on SQLite and Postgres, both modes (django 318/1, email 310/9); live HTTP on a fresh instance: replay → 401, active token → 401 (was 200), all of the user's rows revoked. Whole-branch review: two Important fixed (plan text amended, docs); a pre-existing concurrent-refresh 401 parked in IDEAS.
**Open state:** Branch `fix/refresh-reuse-revocation` not pushed: waiting on the owner's go to publish (the PR names the weakness). Projects generated from `v0.1.0` must port the change by hand.
**Focus:** Owner request (auth audit fix); not a milestone item. Lands in `v0.2.0` if merged before the tag.
**Commits:** 72ffaa3, 1309fb1, a3d78e8

## 2026-12-07 10:05 — Models docs: examples show where the session comes from [tags: docs]
**Done:** `docs/models.md`: the query, mutation and instance-method examples now sit in endpoints that get `session` from `get_async_session`, with their imports; a line points scripts and tasks to `async_session_factory()`. The count example filtered on `is_published`, which the example `Post` lacks; now `author_id`. Checked: the doc's blocks, copied verbatim into a generated project, run as endpoints on Postgres; the import endpoint's rows are read back by the next request (no manual commit).
**Open state:** Branch `docs/models-session-examples` (with the 09:20 log commit) not pushed.
**Focus:** Owner request; not a milestone item.
**Commits:** ee4891e

## 2026-12-07 09:20 — Round 2 on master via #24; branches deleted [tags: workspace]
**Done:** #9–#23 were merged in order, but merged branches were kept, so #10–#23 each landed on the branch below and `master` got only the plan. Opened #24 (`fix/rate-limit-fail-open` 6749dcf, same files as e9b1389) into `master`; owner merged it (79c48ca). Checked every branch: all work in `master`; the only commits left outside were GitHub's PR merge commits, parents in `master`, no changes of their own. Deleted all 15 round 2 branches locally and on origin. Lesson: with auto-delete off, merging a stack needs each merged branch deleted (or the base retargeted) before the next merge.
**Open state:** Real Dokploy deploy not done; `v0.2.0` not tagged. This entry is on `chore/log-round-2-merge`, not pushed.
**Commits:** none besides this log (merge 79c48ca by owner)

## 2026-12-04 21:40 — Round 2 pushed; stacked PRs #10–#23 opened [tags: workspace]
**Done:** Pushed the 14 round 2 branches to origin as AGTGreg. Opened PRs #10 (A1) → #23 (D1), each based on the branch below it; #10 sits on #9 (the plan). Each PR body states its task, what changed, what was checked and the review outcome; #20 and #22 ask the owner to decide on DEC-010 and DEC-011; #23 names the open real Dokploy deploy. Private-name sweep of master..fix/dokploy-compose and the PR bodies: no hits. `v0.2.0` not tagged.
**Open state:** PRs await owner review and merge in order with merge commits. The repo does not delete merged branches, so the owner deletes each merged branch to move the next PR's base to `master`. Real Dokploy deploy not done. DEC-010 and DEC-011 not yet accepted.
**Commits:** none (push and PRs only; last log commit b2315b1)

## 2026-12-04 21:15 — B2 and D1 reviews closed; stack-tip suite green [tags: core, deploy, template, docs]
**Done:** Stack-tip suite at b3c3602 green on SQLite and Postgres, both modes (django 316/1, email 308/9). B2 review (`wf_a6b57e6d-41a`): 1 finding upheld by two lenses. Removing slowapi's handler also prints one "ratelimit ... exceeded" line with the client IP per 429 (probe confirmed); documented in `docs/security.md` and the comment (019c453, merged 6f56883); kept, not filtered: projects with logging configured got these lines before, and access logs already carry the IP. D1 review (`wf_b9ef77c1-0e8`): 3 upheld. Step 3 sent secrets into the tracked `prod.env.example`; the alias broke for names like "[Beta] App" or "Foo;Bar"; the header said every service reads `.env`. Fixed in 8cae9fe: hidden copier variable `project_host` (a-z, 0-9, hyphens), checked on nine names. Project-name validation parked in `proto/IDEAS.md`.
**Open state:** Suite after 8cae9fe green on SQLite, both modes (316/1, 308/9); alias renders in both Dokploy files. Real Dokploy deploy: owner, before `v0.2.0`. Owner to accept DEC-010 and DEC-011 at PR review. Branches local, not pushed.
**Commits:** 019c453, 8cae9fe; merge 6f56883

## 2026-12-04 20:39 — A5 review fixes; D1 Dokploy compose file; stack merged up [tags: core, deploy, docs]
**Done:** A5 review (`wf_5b11ca93-d73`, resumed): 3 findings upheld 3/3. DEC-010's Why misstated DEC-007's failure (probe, SQLAlchemy 2.1.9: saving through the second session raises, nothing is silently lost); `conventions.md` lacked the after-response exception; `yield` endpoints run their whole body after the commit (probe, FastAPI 0.149.0). Fixed in aa3ecda (DEC-010 Why corrected before merge), merged up B1 64261d4, B2 1b92143, D1 b3c3602. B1 merged into B2 (f8b6d16): suite green, both modes (django 316/1, email 308/9). D1 (543a362, G27/G29): `.env` in all services, nginx config baked into `nginx/Dockerfile.dokploy`, `dokploy-network` + Traefik label, app alias `<slug>-app` (both files now `.jinja`). Plan steps 1–2 pass. Local run on a stand-in `dokploy-network` with DEBUG=0: all healthy, `/health` and a signup (201) through nginx, nginx serves with its conf deleted from the checkout. The `app` name collision itself did not reproduce (Docker DNS answered with the default-network match).
**Open state:** Reviews running: B2 (`wf_a6b57e6d-41a`, resumed), D1 (`wf_b9ef77c1-0e8`). Stack-tip suite (SQLite + Postgres) running. Real Dokploy deploy: owner, before `v0.2.0`. Branches local, not pushed.
**Commits:** aa3ecda, 543a362; merges f8b6d16, 64261d4, 1b92143, b3c3602

## 2026-12-04 11:15 — C3 and B1 review fixes; paused before D1 [tags: admin, core, docs]
**Done:** Review of 90a5b6d (`wf_5da2d9da-00a`): 1 doc finding upheld 3/3. `none_as_null` on the base JSON is ignored by a `with_variant(JSONB())` column (probe: asyncpg binds `'null'`). Fixed in `docs/admin.md` (30024f3), merged up C4 f6b1cc6, C5 14777cb, C6 67c3613, A5 70ccfb7, B1 a171f81. C6 correctness lens (`wf_14aba76b-033`): nothing upheld. B1 review (`wf_819c65c6-4ad`): 3 doc findings upheld 3/3. security.md said DEBUG turns on SQL echo; DB_ECHO prints values only while DEBUG is on; `hide_parameters` does not cover the driver's own error text (probe: asyncpg quotes the value). Fixed in 46d93b4: security.md, models.md, the settings comment, and the engine and test docstrings.
**Open state:** 46d93b4 changes only docs, comments and docstrings; suite not re-run. `fix/sql-echo-params` NOT yet merged into `fix/rate-limit-fail-open` (held back while the B2 review reads the tree). A5 review `wf_5b11ca93-d73`: result not read yet (session dir `subagents/workflows/wf_5b11ca93-d73/journal.jsonl`). B2 review running. D1 not started. Branches local, not pushed.
**Commits:** 30024f3, 46d93b4; merges f6b1cc6, 14777cb, 67c3613, 70ccfb7, a171f81

## 2026-12-04 11:08 — B2: rate limits count in process memory while Redis is down [tags: core, docs]
**Done:** G17: with Redis down every limited endpoint answered 500. DEC-008's `swallow_errors` still answers 500 in slowapi 0.1.10 (missing `view_rate_limit`), so DEC-011 replaces it: `RATE_LIMIT_MEMORY_FALLBACK` (default on) turns on `in_memory_fallback_enabled`, which keeps serving and limiting, counted per process. `build_limiter` removes slowapi's record-dropping handler so the fallback warning reaches stderr. `docs/security.md` updated. `djast/tests/test_rate_limit_fallback.py` (4 tests; the stderr test fails without the handler fix). Dev app with Redis stopped: login 401×5 then 429, warning in the app log. Suite green on SQLite, both modes (django 316/1, email 308/9); no DB change, so no Postgres run.
**Open state:** B2 review `wf_a6b57e6d-41a` running. DEC-011 departs from what the owner approved as D3 (`swallow_errors`): owner to accept at PR review. Branches local, not pushed.
**Commits:** e921eb3

## 2026-12-04 10:34 — B1: DB_ECHO; SQL values hidden unless DEBUG [tags: core, docs]
**Done:** G19/G26: `DB_ECHO` (default off) drives engine echo instead of `DEBUG`; `build_engine(..., hide_parameters=True)` by default, app engine `hide_parameters=not settings.DEBUG`; `docs/models.md` documents both. `djast/tests/test_database.py` (4 tests) fails on the old code, including a failed statement whose message carried its value. Dev app log: no SQL lines. Suite green on SQLite and Postgres, both modes (django 312/1, email 304/9). C5 review closed: nothing upheld (completeness lens rerun).
**Open state:** Reviews running: B1, A5, 90a5b6d, C6's correctness lens. Branches local, not pushed.
**Commits:** ae4cbe8

## 2026-12-04 10:29 — A5: session commits before the response; G14 documented [tags: core, docs]
**Done:** G16 reproduced (no row at `http.response.start`), then fixed in `djast/database.py`: `get_async_session` is a plain dependency over a `scope="function"` generator, so every spelling shares one session that commits before the response (DEC-010, replaces DEC-007: per-site scopes would give mixed spellings two sessions, proven by a probe). No call sites changed; overrides still work; FastAPI 0.135.1 floor probed. G14 probed on SQLAlchemy 2.0.58 and 2.1.9: savepoint ends fire `after_commit`/`after_rollback`; documented in `docs/models.md` with timing and the closed-session limit. Real path on the dev app: signup→login, change-password saved. Suite green on SQLite and Postgres, both modes (django 308/1, email 300/9). Installed: fastapi 0.149.0, SQLAlchemy 2.1.9, starlette 1.10.0. Stage A done.
**Open state:** A5 review (run started after this commit) running; reviews of 90a5b6d and the two failed C5/C6 lenses running. DEC-010 widens D2 (project endpoints commit before the response too): owner to accept at PR review. Branches local, not pushed.
**Commits:** 61e1c5a

## 2026-12-04 10:23 — C3 second fix, merged up; C5/C6 reviews closed [tags: admin, docs]
**Done:** Review of c055d00 (run `wf_70bf20d4-d60`) upheld 2 regressions: JSON typing in `get_schema` broke read schemas (TypeDecorator objects, JSON null), and `null()` broke MutableDict columns and listeners. Fixed in 90a5b6d: `get_schema` restored; JSON types and the null rule live in the admin write schema only (`registry.py`); None passes through, `docs/admin.md` points to `JSON(none_as_null=True)` for SQL NULL. New tests fail on c055d00; admin tests pass on SQLAlchemy 2.0.58 too. Merged up C4 f0bafdb, C5 8603e86, C6 6516bbe. C5 review (`wf_dda62630-06b`): nothing upheld. C6 review (`wf_14aba76b-033`): nothing upheld by majority; its 1-of-2 point (conventions.md still demanded the full suite after every change) fixed in 7d3d800. C6 tip suite green on SQLite and Postgres, both modes (django 306/1, email 298/9).
**Open state:** Not yet reviewed: 90a5b6d; C5's completeness lens and C6's correctness lens (both failed on a usage limit). A5 work stashed, suite green, not committed. Branches local, not pushed.
**Commits:** 90a5b6d, 7d3d800; merges f0bafdb, 8603e86, 6516bbe

## 2026-12-03 22:21 — C6: smoke test list [tags: docs]
**Done:** P7 (G6): `app/smoke_tests.txt` with the 18 Djast test ids from the downstream list (its project-specific header replaced); `docs/testing.md` → "Smoke tests" gives the inner-loop command (`sh -c`, so the `grep` runs in the container). Generated instance: all 18 ids collect; the documented command with a throwaway `myapp` passes in both auth modes (18 passed each). Stage C done.
**Correction:** the C5 entry's time is wrong: its commit was 22:16, not 22:25.
**Open state:** Reviews running: C3 fix (`wf_70bf20d4-d60`), C5 (`wf_dda62630-06b`), C6 (`wf_14aba76b-033`). C6 was committed on `feat/api-docs-switch` by mistake; that branch was moved back to 6b0f2d7 and `test/smoke-list` holds C6 (no commit rewritten). Branches local, not pushed.
**Commits:** 560b382

## 2026-12-03 22:25 — C5: API docs off unless API_DOCS_ENABLED is set [tags: core, docs]
**Done:** P6 applied and adapted (G10): `API_DOCS_ENABLED` (default off) in `settings.py.jinja`; `main.py` serves `/docs`, `/redoc`, `/openapi.json` only when on. `djast/tests/test_api_docs.py` checks the class default and both directions (fails on the old `main.py`). `dev.env.jinja` switches it on (so `dev.env.example` too), `prod.env.example.jinja` has it commented out; `docs/production-deployment.md` Environment Reference and `quickstart.md` updated. Generated instance: 200 on all three with dev.env, 404 without. Suite green on SQLite, both modes (django 304/1, email 296/9).
**Open state:** Reviews running: C5 (run `wf_dda62630-06b`) and the C3 fix (run `wf_70bf20d4-d60`). Branch `feat/api-docs-switch` moved to the C4 tip before this commit (it held no own commits). Branches local, not pushed.
**Commits:** 1541775

## 2026-12-03 22:10 — C3 review: JSON schema type, nulls, linter; merged up [tags: admin, core, docs]
**Done:** C3 review (run `wf_bf4c5ee9-a25`) findings fixed forward on `fix/admin-json-field`: `get_schema` types JSON columns as `JsonValue`, not `python_type` (dict on SQLAlchemy 2.0, object on 2.1; on 2.0.58 lists and strings failed, now the full suite passes there too); NOT NULL JSON rejects null ("Input should not be null", shown under the field); an emptied nullable JSON field stores SQL NULL; no lint mark on an empty editor; `docs/admin.md` corrected. Browser-checked on Postgres. Merged into `fix/admin-writes-no-500` with a merge commit (logged hashes kept). Suite green on SQLite and Postgres, both modes, on both tips (merged: django 301/1, email 293/9). Callable defaults parked in `proto/IDEAS.md`.
**Open state:** Review of c055d00 (run `wf_70bf20d4-d60`) running. Branches local, not pushed.
**Commits:** c055d00, merge 55e5a7a

## 2026-12-03 21:56 — C4 review: 422 detail drops input; Starlette floor [tags: admin]
**Done:** C4 review workflow upheld 2 findings, fixed forward: the 422 detail also leaves out `input` (datetimes, Decimals or a record are not always JSON, and it echoed submitted values); the model-validator test now uses datetimes and fails on 594d240. `requirements.txt` floors `starlette>=0.48.0` (first release with `HTTP_422_UNPROCESSABLE_CONTENT`). Two pre-existing misleading admin answers parked in `proto/IDEAS.md`. Suite green on SQLite and Postgres, both modes (django 298/1, email 290/9). Closes the C4 review.
**Open state:** C3 review (run `wf_bf4c5ee9-a25`) upheld 9 findings: the JSON schema type depends on the SQLAlchemy minor version (2.0.x types it `dict`), and an empty editor saves JSON null into NOT NULL columns. Fix on `fix/admin-json-field` next, then merge it up the stack. Branches local, not pushed.
**Commits:** 7bebabf

## 2026-12-03 21:13 — C4: admin writes never 500; 422 constant renamed [tags: admin]
**Done:** P5 applied: delete and bulk delete inside `_handle_write_errors` (ValueError → 400, blocked by a foreign key → 409, B9); 422 details without ctx/url (B12); `HTTP_422_UNPROCESSABLE_CONTENT` (B4). The 5 new tests fail on the old `views.py`. Postgres real path with a throwaway RESTRICT FK: 409 for both deletes. A field validator's error now serialises, so C3's listener case is a 422 from here on. Suite green on SQLite and Postgres, both modes (django 298/1, email 290/9); warnings 6 → 1.
**Open state:** C3 and C4 review workflows running (runs `wf_bf4c5ee9-a25`, and C4's). Branches local, not pushed.
**Commits:** 594d240

## 2026-12-03 21:05 — C3: admin json field type and JSON editor [tags: admin, core, docs]
**Done:** P1 + P3 rebuilt on C2's fixes (G1): `ColumnMeta.is_json` (also a TypeDecorator over JSON; its test failed first), `json` admin type, lazy CodeMirror editor, parse-on-save, compact list, three pinned deps; `docs/admin.md` notes the number round trip. Browser check found a P3 bug: a new record's editor showed `""`; fixed (empty editor). Suite green on SQLite and Postgres, both modes (django 293/1, email 285/9). `wip/c3-json-field` squashed in and deleted.
**Open state:** C3 review workflow (run `wf_bf4c5ee9-a25`) running. A listener's Pydantic `ValidationError` returns 500 until C4 (B12), seen in the browser. Branches local, not pushed.
**Commits:** 2d1667e

## 2026-12-03 20:57 — C2 review: two misplaced errors fixed [tags: admin]
**Done:** C2 review workflow (run `wf_81136c60-b76`) upheld 2 findings 3/3: a new user's password error and errors on a column named `body` went to the top box. Fixed forward in `DetailScreen.tsx` (the reviewers' suggested fix); browser-checked both with real backend 422s, plus a "body"-prefixed error; rebuilt (Node v24.11.0). 5 skeptic calls failed on a usage limit; their two findings were duplicates of the upheld ones. This closes the previous entry's open C2 review.
**Open state:** C3 still half-done on `wip/c3-json-field` (see the previous entry): rebase onto this branch next. Branches local, not pushed.
**Commits:** dc3f7da

## 2026-12-03 19:51 — C2 done; C3 half-done; paused by owner [tags: admin]
**Done:** C2 (P2): admin form shows every save error, nested ones under their field (B11); browser-checked with mocked and real 422s; rebuilt, two builds same names. C3 started on `wip/c3-json-field` (29a0bf4, unverified): P1 + P3 applied; `ColumnMeta.is_json` detects a TypeDecorator over JSON (new test failed first, passes); `docs/admin.md` notes the JSON number round trip; JSON tests 52 passed.
**Open state:** C2 review workflow (run `wf_81136c60-b76`) still running at pause: read its journal before building on C2. C3 not verified: the browser check ran against a stale generate (old build), so regenerate, then do plan C3 Step 4 and the full suite; also check the listener `ValidationError` case (expect 500 until C4/P5). Then rebase `wip/c3-json-field` onto this commit, squash into one C3 commit on `fix/admin-json-field`, delete the wip branch. All branches local, not pushed.
**Commits:** 041f085

## 2026-12-03 19:38 — C1: reproducible admin build [tags: admin]
**Done:** P4 applied: `app/admin/frontend/src/index.css` excludes `build_output/` from Tailwind's sources (B10). A class planted only in the old build leaked into the new CSS without the line, not with it; two builds give the same names, equal to the committed `build_output/` (unchanged). Host Node v24.11.0, `npm ci`. One-line change verified by that experiment, so no review workflow.
**Open state:** Branch `fix/admin-build-reproducible`, not pushed.
**Commits:** 37241ed

## 2026-12-03 19:35 — A4: quickstart, admin update, deploy notes [tags: docs]
**Done:** `quickstart.md` step 1 generates with copier (B7); `docs/admin.md` routes table matches `admin/views.py`, update is PUT with every required field (G24); `docs/production-deployment.md` notes the first-`up` static volume race (G13) and basic auth blocking the admin, with an nginx exemption example (G30). Review workflow: no findings from any of the three lenses. Generated at this point: `MyProject/` with `dev.env.example`; suite green (django 288 passed/1 skipped, email 280/9).
**Open state:** Branch `docs/quickstart-and-deploy`, not pushed.
**Commits:** 68fe2a5

## 2026-12-03 19:35 — A3: dev.env.example committed, dev.env ignored [tags: template, docs]
**Done:** DEC-009 built. `_generate_secrets.py` writes `dev.env.example` before filling `dev.env`, only on a fresh copy (an automated security review flagged that a re-run over a filled `dev.env` would copy real secrets into it; guarded and tested), and its anchored patterns leave the commented `# DB_PASSWORD` line alone (Q2). Generated `.gitignore` ignores `dev.env` (Q1); `prod.env.example` sets `AUTH_USER_MODEL_TYPE` (G28); README Quick Start for a fresh clone. Review workflow: 1 finding upheld 3/3 by all three lenses (README overstated the guard), fixed before commit. `proto/IDEAS.md` answers-file idea notes the update-time task.
**Correction:** three earlier entries carry wrong times. Per their commits: "Owner approved" was by 18:49 (not 19:05), A1 18:59 (not 20:05), A2 19:01–19:14 (not 20:40).
**Open state:** Branch `fix/env-files`, not pushed.
**Commits:** 77886c0

## 2026-12-03 20:40 — A2: folder name keeps inner capitals; no empty .git [tags: template]
**Done:** `copier.yml`: `project_pascal` default capitalises each word's first letter only (B1; "GameHub" was `Gamehub/`); `.git/`, `.claude/`, `.specs/` lose the trailing slash that left an empty folder (B2, same mechanism as DEC-002). Generates for three names checked. Review workflow: no finding upheld. `proto/IDEAS.md` still lists the empty `.git/` idea: for the owner's sweep when the Milestone completes.
**Open state:** Branch `fix/copier-output`, not pushed.
**Commits:** 3871b44

## 2026-12-03 20:05 — A1: generated projects stop shipping CLAUDE.md and CHANGELOG.md [tags: template, docs]
**Done:** DEC-006 built. Deleted `{{ project_pascal }}/CLAUDE.md.jinja` and `CHANGELOG.md`; rules moved to `docs/conventions.md`; `docs/testing.md` fixture table fixed (B5); `README.md.jinja` holds the one docs index; `AGENTS.md` and `copier.yml` comments updated. Review workflow (3 lenses, 3 skeptics each): 1 finding upheld (a duplicate Documentation section), fixed before commit.
**Open state:** Branch `fix/stop-shipping-agent-files` (stacked on `docs/fix-plan-round-2`), not pushed.
**Commits:** 1e34539

## 2026-12-03 19:05 — Owner approved the round 2 plan; Milestone set [tags: workspace]
**Done:** Owner took D1–D6 as recommended: DEC-007 (write endpoints commit before the response), DEC-008 (rate limits fail open), DEC-009 (`dev.env.example`). First Milestone = plan stages A–D + `v0.2.0` (`proto/STATE.md`). Plan states the execution order and stacked branches; host Node v24.11.0 for admin builds (owner did not choose).
**Open state:** Implementation starts on stacked branches off `docs/fix-plan-round-2`.
**Commits:** d805236

## 2026-12-03 18:39 — Round 2 fix plan from a downstream project's findings; DEC-006 [tags: workspace, template, docs]
**Done:** Triaged a downstream project's findings log against `master`: [proto/docs/djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md) (stages A–D as tasks, E needs design, decisions D1–D6). Template code unchanged since `c89aadf`; B1, B2, Q1, Q2 confirmed by a generate; patches P1–P6 apply in the plan's order to a clean worktree. DEC-006: stop shipping `CLAUDE.md`/`CHANGELOG.md` (owner). B3 dropped (owner). Committed the 2026-12-01 record edits on this branch (6074911), which settles that entry's open state.
**Open state:** Branch `docs/fix-plan-round-2` not pushed, no PR. Plan awaits owner review and D1–D6. DEC-006 not built: `AGENTS.md:84`, `:87` and `:270` still state the old rule until task A1. No code changed.
**Focus:** No Milestone defined yet; direct owner request. The plan is the proposed first Milestone.
**Commits:** 6074911, 263b0f9

## 2026-12-01 15:41 — PR #8 merged; branch and caveman leftovers deleted [tags: workspace]
**Done:** Owner merged PR #8 (6fd0517). Deleted `chore/proto-framework` locally and on GitHub. Deleted `~/.claude/hooks/` (caveman scripts only) and `~/.claude/.caveman-active` (owner request). `proto/STATE.md` → Next and Standing updated.
**Open state:** These record updates sit on `master` uncommitted; the branch-per-change rule has no exception for record-only commits — owner to decide.
**Focus:** No Milestone defined yet; direct owner request.
**Commits:** none

## 2026-12-01 15:36 — Branch pushed, PR #8 opened; caveman hooks removed [tags: workspace]
**Done:** Pushed `chore/proto-framework` as AGTGreg and opened [PR #8](https://github.com/AGTGreg/Djast/pull/8) to `master`. Removed the two caveman hooks from global `~/.claude/settings.json` (owner request). `proto/STATE.md` → Next points at the PR.
**Open state:** PR #8 awaiting owner review and merge. Unused caveman scripts remain in `~/.claude/hooks/`.
**Focus:** No Milestone defined yet; direct owner request.
**Commits:** none (push, PR and global settings only)

## 2026-12-01 15:33 — Proto integration audit: conflicts and gaps closed [tags: workspace, template, docs]
**Done:** Audit fixes in `AGENTS.md`, `copier.yml` (`/docs` exclude, verified with a probe file before and after), `proto/docs/README.md`, `architecture.md`, DEC-005 (release scheme). Outside the repo: `autoMemoryEnabled: false` in `.claude/settings.local.json`; a precedence line in global `~/.claude/CLAUDE.md` so proto's answer rules win in proto projects; OpenViking project card updated. Co-Authored-By allowed again (owner). The three earlier entries' "(this commit)" lines are 7fbb4e5, e559993, f4a987c (newest last).
**Open state:** Branch `chore/proto-framework` not pushed, no PR yet — awaiting owner. Caveman hooks still run from global `~/.claude/settings.json` although the plugin was removed — owner to confirm removing them.
**Focus:** No Milestone defined yet; direct owner request.
**Commits:** 3e398e4

## 2026-12-01 15:01 — Plan docs into proto/docs; worklog replaces CHANGELOG; proto answer style [tags: workspace, docs]
**Done:** Moved [djast-fix-plan.md](docs/djast-fix-plan.md) and [djast-framework-repairs.md](docs/djast-framework-repairs.md) into `proto/docs/`, with the client project's name replaced by "the downstream project", plus date and status lines; dropped their `.gitignore` entries. Deleted the root `CHANGELOG.md` and its `copier.yml` exclude (DEC-003). Answer style per DEC-004. Deleted the two Djast facts from global auto-memory (now `AGENTS.md` hard rules).
**Open state:** Branch `chore/proto-framework` not pushed, no PR yet — awaiting owner. Global 150-word rule: owner to confirm (STATE → Waiting on).
**Focus:** No Milestone defined yet; direct owner request.
**Commits:** (this commit)

## 2026-12-01 14:51 — Exclude workspace from generated projects; `make dev` builds HEAD [tags: workspace, template]
**Done:** `copier.yml` excludes `/AGENTS.md`, `/CLAUDE.md`, `/proto`; `Makefile` `dev` passes `--vcs-ref=HEAD`, since Copier builds the latest tag by default. Verified by generating at HEAD before (leaked) and after (clean). DEC-001, DEC-002 recorded; `copier update` gap and empty `.git/` leak parked in `proto/IDEAS.md`. `CHANGELOG.md` 01-12-26.
**Open state:** Branch `chore/proto-framework` not pushed, no PR yet — awaiting owner.
**Focus:** No Milestone defined yet; workspace setup was a direct owner request.
**Commits:** (this commit)

## 2026-12-01 14:48 — Project initialized with proto-init [tags: workspace]
**Done:** ProtoFramework v2.0.0 scaffolded (modules: architecture, working-docs). Context filled from: interview + codebase scan + OpenViking project card.
**Open state:** Milestone undefined (owner). Owner calls listed in STATE → Waiting on. `architecture.md` data-model sketch partial. Workspace not yet excluded from generated projects (next commit).
**Commits:** (init commit)
