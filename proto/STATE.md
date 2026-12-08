# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-08

## Next

1. Owner: the real Dokploy deploy of a project generated from `master`. The layout changed (DEC-016): the project is the generated folder and the compose file sits at its root.
2. Then tag `v0.2.0` on `master` (owner's go-ahead). Until the tag, `copier copy gh:AGTGreg/Djast` builds `v0.1.0` (`my-project/MyProject/`) while `master`'s README says `cd my-project`.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

No stages.

## Milestone

Round 2 fixes ([plan](docs/djast-fix-plan-2026-12.md)), set by the owner 2026-12-03.

- [x] Stage A: generation, env files, docs, commit timing (A1–A5)
- [x] Stage B: SQL echo and logged parameters, rate limits with Redis down (B1–B2)
- [x] Stage C: admin patches, API docs switch, smoke test list (C1–C6)
- [ ] Stage D: Dokploy compose file, verified by a real Dokploy deploy (D1) — built and checked locally (543a362); real deploy open
- [ ] All PRs merged and `v0.2.0` tagged — merged 2026-12-07 (#24, 79c48ca); tag open

## Standing

- `master` = 474a532: round 2 merged (PR #24 carried #10–#23, 79c48ca), the models docs examples (PR #25), the refresh-token reuse fix (PR #26, DEC-012), social login linking and email case (PR #27, DEC-013, DEC-014), the user docs moved to the repo root (PR #28, DEC-015), then the OAuth docs example and tests, the refresh race fix and `copier update` support (PRs #29–#33, DEC-016). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it until `v0.2.0` is tagged.
- Generated projects render straight into the destination folder, ship `.copier-answers.yml`, and `copier update` keeps `dev.env` (DEC-016, PR #33): a MINOR change for `v0.2.0`.
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- Seven stacked local branches, not pushed, each to become its own PR against `master`, in this order: `fix/project-name-check` (copier.yml name validator; also carries the `chore/log-pr-33-merge` log), `fix/admin-react-router` (react-router 7.18.7, bundle rebuilt), `fix/admin-error-answers` (set-password 404, constraint answers), `fix/admin-callable-defaults` (column defaults on create), `fix/admin-form-defaults` (new-record form prefills defaults), `feat/oauth-link` (link flow, DEC-017, DEC-018, DEC-019), `fix/oauth-login-browser-check` (sign-in bound to the browser, DEC-020).
- `feat/oauth-link` and `fix/oauth-login-browser-check` change behaviour for `v0.2.0` (MINOR): social login no longer joins an existing account by email; a logged-in user with a verified address (and their password, if they have one) links a provider; every OAuth flow must finish in the browser that started it. A project's frontend needs a Link button, a page at `OAUTH_LINK_REDIRECT_URL`, and must open `/authorize` as a navigation.

## Waiting on

- Owner: the real Dokploy deploy before `v0.2.0`.
- Owner: go-ahead to push the seven local branches and open their PRs.
- Owner: confirm DEC-018 (linking needs a verified address).
