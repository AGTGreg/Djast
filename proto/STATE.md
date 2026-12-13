# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-13

## Next

1. Release `v0.2.0`: the release PR refreshes `template/app/constraints.txt` (DEC-038) and adds the stage-3 lines to the release notes in the [round-3 plan](docs/djast-fix-plan-round-3.md) ("Release notes for v0.2.0"); after it merges, tag `v0.2.0` and record it. Until the tag, `copier copy gh:AGTGreg/Djast` builds `v0.1.0` (`my-project/MyProject/`) while `master`'s README says `cd my-project`.
2. Round-3 plan done: stage 1 merged 2026-12-12 (#43-#56), stage 2 on 2026-12-13 (#57-#89), stage 3 on 2026-12-13 (ddd96bf, DEC-040 to DEC-047). The reviews' minors are parked in `IDEAS.md`.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

No stages.

## Milestone

Round 2 fixes ([plan](docs/djast-fix-plan-2026-12.md)), set by the owner 2026-12-03.

- [x] Stage A: generation, env files, docs, commit timing (A1–A5)
- [x] Stage B: SQL echo and logged parameters, rate limits with Redis down (B1–B2)
- [x] Stage C: admin patches, API docs switch, smoke test list (C1–C6)
- [x] Stage D: Dokploy compose file (D1) — built and checked locally (543a362); the real-deploy check was dropped by the owner 2026-12-12 (DEC-023)
- [ ] All PRs merged and `v0.2.0` tagged — merged 2026-12-07 (#24, 79c48ca); round-3 fixes merged 2026-12-13 (ddd96bf); tag open, after the release PR (DEC-022, DEC-038)

## Standing

- `master` = ddd96bf: round 2 merged (PR #24 carried #10–#23, 79c48ca), then PRs #25–#33 (DEC-012 to DEC-016), then #34–#40 merged 2026-12-08: project name validator, react-router, admin answers and defaults, the OAuth link flow (DEC-017, DEC-018, DEC-019, DEC-021) and the sign-in browser check (DEC-020). #41–#42 (2026-12-11): logs and the ProtoFramework v2.1.0 update. #43–#56 (2026-12-12): round-3 stage 1 (DEC-022 to DEC-029). #57–#89 (2026-12-13): round-3 stage 2 (DEC-030 to DEC-039). ddd96bf (2026-12-13): round-3 stage 3, merged from the advisory's private fork (DEC-040 to DEC-047). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it until `v0.2.0` is tagged.
- Generated projects render straight into the destination folder, ship `.copier-answers.yml`, and `copier update` keeps `dev.env` (DEC-016, PR #33): a MINOR change for `v0.2.0`.
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- The OAuth changes (#39, #40) change behaviour for `v0.2.0` (MINOR): social login no longer joins an existing account by email; a logged-in user with a verified address (a setting, on by default) and their password, if they have one, links a provider; every OAuth flow must finish in the browser that started it. A project's frontend needs a Link button, a page at `OAUTH_LINK_REDIRECT_URL`, and must open `/authorize` as a navigation.

## Waiting on

- Owner: merge the log PR and the release PR; then the `v0.2.0` tag.
