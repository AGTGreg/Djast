# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-08

## Next

1. Owner: decide whether to push the four local branches (stacked, see Standing) and open their PRs.
   Merge `feat/copier-update` right before tagging `v0.2.0`: until the tag, `copier copy gh:AGTGreg/Djast` still builds `v0.1.0` (`my-project/MyProject/`) while `master`'s README would say `cd my-project`.
2. Owner: the real Dokploy deploy of a project generated from `master` once they merge: the generated layout changed (DEC-016), so the compose file now sits at the project root.
3. Then tag `v0.2.0` on `master` (owner's go-ahead).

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

- `master` = ad4378b: round 2 merged (PR #24 carried #10–#23, 79c48ca), the models docs examples (PR #25), the refresh-token reuse fix (PR #26, DEC-012), social login linking and email case (PR #27, DEC-013, DEC-014), then the user docs moved to the repo root (PR #28, DEC-015). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it until `v0.2.0` is tagged.
- `feat/copier-update`: Copier renders `template/` straight into the destination, projects ship `.copier-answers.yml`, and `copier update` keeps `dev.env` (DEC-016). It changes the generated layout (no `MyProject/` level): a MINOR change, meant for `v0.2.0`.
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- Local, not pushed, each branch on the one before: `chore/log-pr-28-merge` (PR #28 merge log) → `docs/oauth-username-example` → `test/oauth-provider-email` → `fix/refresh-race` → `feat/copier-update`.

## Waiting on

- Owner: go to push the local branches; then the real Dokploy deploy before `v0.2.0`.
