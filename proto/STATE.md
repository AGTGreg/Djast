# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-13

## Next

1. Round-3 fix plan ([public part](docs/djast-fix-plan-round-3.md); the rest in `~/Documents/djast-audit/FIX-PLAN-PRIVATE-2026-12-12.md`). Stage 1 merged to `master` on 2026-12-12 (#43-#56, 8816f29). Stage 2 implemented: Tasks 2.1-2.31 on 31 stacked local branches (`fix/admin-server-default-editable` ... `docs/spa-build-output`, last commit 55cf3b0), DEC-030 to DEC-038; reviewed (no Critical) and fixed on a 32nd branch, `fix/stage-2-review` (07609cd); suite 550/545 in both modes. The owner parked the review's minors (`IDEAS.md`) and chose how the PRs land (DEC-039). Pushed and opened as PRs #57-#89 on 2026-12-13 (#57 = `chore/log-pr-56-merge`, the stage-2 plan and records; #89 = `fix/stage-2-review`). Next: the owner merges them bottom-up into `master`, each with a merge commit (DEC-039). Handoff: `~/Documents/djast-audit/HANDOFF.md`.
2. Then stage 3 (private; owner's go-ahead).
3. Then tag `v0.2.0` with the release notes in the plan ("Release notes for v0.2.0"); refresh `template/app/constraints.txt` in the release PR first (DEC-038). Until the tag, `copier copy gh:AGTGreg/Djast` builds `v0.1.0` (`my-project/MyProject/`) while `master`'s README says `cd my-project`.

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
- [ ] All PRs merged and `v0.2.0` tagged — merged 2026-12-07 (#24, 79c48ca); tag open, after the round-3 fixes (DEC-022)

## Standing

- `master` = 8816f29: round 2 merged (PR #24 carried #10–#23, 79c48ca), then PRs #25–#33 (DEC-012 to DEC-016), then #34–#40 merged 2026-12-08: project name validator, react-router, admin answers and defaults, the OAuth link flow (DEC-017, DEC-018, DEC-019, DEC-021) and the sign-in browser check (DEC-020). #41–#42 (2026-12-11): logs and the ProtoFramework v2.1.0 update. #43–#56 (2026-12-12): round-3 stage 1 (DEC-022 to DEC-029). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it until `v0.2.0` is tagged.
- Generated projects render straight into the destination folder, ship `.copier-answers.yml`, and `copier update` keeps `dev.env` (DEC-016, PR #33): a MINOR change for `v0.2.0`.
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- The OAuth changes (#39, #40) change behaviour for `v0.2.0` (MINOR): social login no longer joins an existing account by email; a logged-in user with a verified address (a setting, on by default) and their password, if they have one, links a provider; every OAuth flow must finish in the browser that started it. A project's frontend needs a Link button, a page at `OAUTH_LINK_REDIRECT_URL`, and must open `/authorize` as a navigation.

## Waiting on

- Owner: review and merge PRs #57-#89, bottom-up, with merge commits (DEC-039).
