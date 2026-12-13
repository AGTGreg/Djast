# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-13

## Next

1. Implement the verified-email OAuth auto-link feature ([plan](docs/djast-feature-plan-oauth-auto-link.md)) on `feat/oauth-auto-link-verified-email`. The owner approved the design and the default on 2026-12-13. The database driver error log stays parked.
2. `v0.2.0` released 2026-12-13 (tag on fcf1b81). Release notes: the [round-3 plan](docs/djast-fix-plan-round-3.md) ("Release notes for v0.2.0"); the earlier changes that projects must act on are under Standing.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

v0.3.0: verified-email OAuth auto-linking (MINOR feature).

## Milestone

OAuth verified-email auto-linking ([plan](docs/djast-feature-plan-oauth-auto-link.md)), approved by the owner 2026-12-13.

- [ ] Setting `OAUTH_AUTO_LINK_VERIFIED_EMAIL` (default on) and the safe auto-link branch
- [ ] Every refusal condition covered by a test
- [ ] Docs, setting reference and env example
- [ ] Fresh review before the full suite
- [ ] Full suite green in both modes on SQLite and Postgres, once
- [ ] DEC-050 recorded and the PR merged

## Standing

- `master` = fcf1b81: round 2 merged (PR #24 carried #10–#23, 79c48ca), then PRs #25–#33 (DEC-012 to DEC-016), then #34–#40 merged 2026-12-08: project name validator, react-router, admin answers and defaults, the OAuth link flow (DEC-017, DEC-018, DEC-019, DEC-021) and the sign-in browser check (DEC-020). #41–#42 (2026-12-11): logs and the ProtoFramework v2.1.0 update. #43–#56 (2026-12-12): round-3 stage 1 (DEC-022 to DEC-029). #57–#89 (2026-12-13): round-3 stage 2 (DEC-030 to DEC-039). ddd96bf (2026-12-13): round-3 stage 3, merged from the advisory's private fork (DEC-040 to DEC-047). #90–#91 (2026-12-13): round-3 records and release notes. Latest release: `v0.2.0` = fcf1b81 (2026-12-13); `copier copy gh:AGTGreg/Djast` builds from it (checked).
- Generated projects render straight into the destination folder, ship `.copier-answers.yml`, and `copier update` keeps `dev.env` (DEC-016, PR #33): a MINOR change for `v0.2.0`.
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- The OAuth changes (#39, #40) change behaviour for `v0.2.0` (MINOR): social login no longer joins an existing account by email; a logged-in user with a verified address (a setting, on by default) and their password, if they have one, links a provider; every OAuth flow must finish in the browser that started it. A project's frontend needs a Link button, a page at `OAUTH_LINK_REDIRECT_URL`, and must open `/authorize` as a navigation.
- `fix/v0.2.1-security-minors` merged as #93 (`f8e1318`): five fixes in `121d997` (email log), `1c1f4a2` (OAuth cap), `603be70` (resend 503), `928f8f6` (three tests), `aa9fc70` (docs), plus `b3afac0` from the fresh review (taskiq worker logs the type, not the SMTP text; two test assertions tightened); DEC-048 and DEC-049. Final full suite: SQLite 594/4 and 589/9, Postgres 594/4 and 589/9 passed (django/email; skipped are mode-specific). Remote and local branches deleted. The database driver error log stays parked (owner, 2026-12-13). `v0.2.1` is not tagged; the next release is planned as `v0.3.0` because the auto-link feature is MINOR.
- Branch `feat/oauth-auto-link-verified-email` holds the approved auto-link plan ([plan](docs/djast-feature-plan-oauth-auto-link.md)); DEC-050 will be recorded with the implementation.

## Waiting on

- Owner: merge the `feat/oauth-auto-link-verified-email` PR when it is ready; after the merge, decide the `v0.3.0` release.
