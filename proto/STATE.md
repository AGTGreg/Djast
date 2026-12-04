# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-03

## Next

Implement [the round 2 fix plan](docs/djast-fix-plan-2026-12.md) in its execution order (A1–A4, C1–C6, A5, B1, B2, D1), one stacked branch and PR per task.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

No stages.

## Milestone

Round 2 fixes ([plan](docs/djast-fix-plan-2026-12.md)), set by the owner 2026-12-03.

- [x] Stage A: generation, env files, docs, commit timing (A1–A5)
- [ ] Stage B: SQL echo and logged parameters, rate-limit fail-open (B1–B2)
- [x] Stage C: admin patches, API docs switch, smoke test list (C1–C6)
- [ ] Stage D: Dokploy compose file, verified by a real Dokploy deploy (D1)
- [ ] All PRs merged and `v0.2.0` tagged

## Standing

- `master` = 6fd0517 (PR #8: proto workspace live, excluded from generated projects). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it. PR #8 needs no release tag: generated projects are unchanged.
- Generated projects cannot run `copier update`: the template ships no answers file. Parked in [IDEAS.md](IDEAS.md).
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- Round 2 tasks done so far (local stacked branches, not pushed): A1–A5, B1, C1–C6 (reviews running: B1, A5, second C3 fix, C6 correctness lens). B2 next. DEC-010 needs the owner's OK at PR review.

## Waiting on

- Owner: merging the stacked PRs bottom-up with merge commits (no squash), and the real Dokploy deploy before `v0.2.0`.
