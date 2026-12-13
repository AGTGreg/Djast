# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-13

## Next

1. Owner: choose the next Milestone. `v0.3.0` is released (tag on `9c8ea1b`); `copier copy gh:AGTGreg/Djast` builds from it (`_commit: v0.3.0`, checked). No code work is open; the database driver error log stays parked (owner, 2026-12-13).
2. Release notes: [v0.3.0](docs/djast-feature-plan-oauth-auto-link.md#release-notes-for-v030). Earlier notes: [v0.2.0](docs/djast-fix-plan-round-3.md) ("Release notes for v0.2.0").

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

v0.3.0 released; no next stage set.

## Milestone

v0.3.0 release ([release notes](docs/djast-feature-plan-oauth-auto-link.md#release-notes-for-v030)).

- [x] Refresh `constraints.txt` on a no-cache build
- [x] Full suite in both auth modes on the refreshed dependencies
- [x] Release notes for v0.3.0
- [x] Release PR #95 merged (`9c8ea1b`)
- [x] Tag `v0.3.0` pushed; `copier copy gh:AGTGreg/Djast` builds from it (checked)
- [x] Release recorded in the worklog

## Standing

- `master` = 9c8ea1b: #93 merged the `v0.2.1` security minors (`f8e1318`), #94 merged the verified-email OAuth auto-link feature (DEC-050), and #95 merged the `v0.3.0` release (constraints refreshed, release notes). Tag `v0.3.0` on `9c8ea1b`; `copier copy gh:AGTGreg/Djast` builds from it (`_commit: v0.3.0`, checked).
- `master` = fcf1b81: round 2 merged (PR #24 carried #10–#23, 79c48ca), then PRs #25–#33 (DEC-012 to DEC-016), then #34–#40 merged 2026-12-08: project name validator, react-router, admin answers and defaults, the OAuth link flow (DEC-017, DEC-018, DEC-019, DEC-021) and the sign-in browser check (DEC-020). #41–#42 (2026-12-11): logs and the ProtoFramework v2.1.0 update. #43–#56 (2026-12-12): round-3 stage 1 (DEC-022 to DEC-029). #57–#89 (2026-12-13): round-3 stage 2 (DEC-030 to DEC-039). ddd96bf (2026-12-13): round-3 stage 3, merged from the advisory's private fork (DEC-040 to DEC-047). #90–#91 (2026-12-13): round-3 records and release notes. Latest release before v0.3.0: `v0.2.0` = fcf1b81 (2026-12-13); `copier copy gh:AGTGreg/Djast` builds from it (checked).
- Generated projects render straight into the destination folder, ship `.copier-answers.yml`, and `copier update` keeps `dev.env` (DEC-016, PR #33): a MINOR change for `v0.2.0`.
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- The OAuth changes (#39, #40) change behaviour for `v0.2.0` (MINOR): social login no longer joins an existing account by email; a logged-in user with a verified address (a setting, on by default) and their password, if they have one, links a provider; every OAuth flow must finish in the browser that started it. A project's frontend needs a Link button, a page at `OAUTH_LINK_REDIRECT_URL`, and must open `/authorize` as a navigation.
- `fix/v0.2.1-security-minors` merged as #93 (`f8e1318`): five fixes in `121d997` (email log), `1c1f4a2` (OAuth cap), `603be70` (resend 503), `928f8f6` (three tests), `aa9fc70` (docs), plus `b3afac0` from the fresh review (taskiq worker logs the type, not the SMTP text; two test assertions tightened); DEC-048 and DEC-049. Final full suite: SQLite 594/4 and 589/9, Postgres 594/4 and 589/9 passed (django/email; skipped are mode-specific). Remote and local branches deleted. The database driver error log stays parked (owner, 2026-12-13). `v0.2.1` is not tagged; the next release is planned as `v0.3.0` because the auto-link feature is MINOR.
- `feat/oauth-auto-link-verified-email` merged as #94 (`77b28b7`): `fd6a074` (setting and safe auto-link branch), `91dd55a` (refusal-condition tests), `c93f92b` (docs), `4407aa6` (docstring from the self-review); DEC-050. Full suite on a fresh `make dev`: SQLite 600/4 and 595/9, Postgres 600/4 and 595/9 passed (django/email). Default is on; release is MINOR (`v0.3.0`). The notification email is parked in `IDEAS.md`.

## Waiting on

- Owner: choose the next Milestone.
