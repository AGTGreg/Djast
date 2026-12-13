# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-13

## Next

1. Owner: review and merge the `fix/v0.2.1-security-minors` PR. After the merge, decide whether to tag `v0.2.1` (PATCH). The database driver error log stays parked (owner, 2026-12-13).
2. `v0.2.0` released 2026-12-13 (tag on fcf1b81). Release notes: the [round-3 plan](docs/djast-fix-plan-round-3.md) ("Release notes for v0.2.0"); the earlier changes that projects must act on are under Standing.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

v0.2.x: polish after the round-3 fixes.

## Milestone

v0.2.1 security minors ([plan](docs/djast-fix-plan-v0.2.1.md)), approved by the owner 2026-12-13; the database log finding stays parked.

- [x] SMTP failure log keeps the recipient out
- [x] OAuth callback caps its `error` parameter
- [x] Failed verification resend answers 503 with CORS
- [x] Three review test gaps covered
- [x] Full suite green in both modes on SQLite and Postgres
- [x] Docs updated (media framing, CSRF docstring, email log, resend 503, OAuth cap)

## Standing

- `master` = fcf1b81: round 2 merged (PR #24 carried #10–#23, 79c48ca), then PRs #25–#33 (DEC-012 to DEC-016), then #34–#40 merged 2026-12-08: project name validator, react-router, admin answers and defaults, the OAuth link flow (DEC-017, DEC-018, DEC-019, DEC-021) and the sign-in browser check (DEC-020). #41–#42 (2026-12-11): logs and the ProtoFramework v2.1.0 update. #43–#56 (2026-12-12): round-3 stage 1 (DEC-022 to DEC-029). #57–#89 (2026-12-13): round-3 stage 2 (DEC-030 to DEC-039). ddd96bf (2026-12-13): round-3 stage 3, merged from the advisory's private fork (DEC-040 to DEC-047). #90–#91 (2026-12-13): round-3 records and release notes. Latest release: `v0.2.0` = fcf1b81 (2026-12-13); `copier copy gh:AGTGreg/Djast` builds from it (checked).
- Generated projects render straight into the destination folder, ship `.copier-answers.yml`, and `copier update` keeps `dev.env` (DEC-016, PR #33): a MINOR change for `v0.2.0`.
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- The OAuth changes (#39, #40) change behaviour for `v0.2.0` (MINOR): social login no longer joins an existing account by email; a logged-in user with a verified address (a setting, on by default) and their password, if they have one, links a provider; every OAuth flow must finish in the browser that started it. A project's frontend needs a Link button, a page at `OAUTH_LINK_REDIRECT_URL`, and must open `/authorize` as a navigation.
- Branch `fix/v0.2.1-security-minors` ready: five fixes in commits `121d997` (email log), `1c1f4a2` (OAuth cap), `603be70` (resend 503), `928f8f6` (three tests), `aa9fc70` (docs), plus `b3afac0` from the fresh review (taskiq worker logs the type, not the SMTP text; two test assertions tightened); DEC-048 and DEC-049. Final full suite: SQLite 594/4 and 589/9, Postgres 594/4 and 589/9 passed (django/email; skipped are mode-specific). The database driver error log stays parked (owner, 2026-12-13).

## Waiting on

- Owner: review and merge the `fix/v0.2.1-security-minors` PR; after the merge, decide whether to tag `v0.2.1` (PATCH).
