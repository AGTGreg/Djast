# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-04

## Next

1. Owner: review and merge PRs #9 → #23 in order, each with a merge commit (no squash). After each merge, press "Delete branch" on that PR: GitHub then moves the next PR's base to `master` (auto-delete is off on this repo). Accept or reject DEC-010 (#20) and DEC-011 (#22) there.
2. After the merge: the real Dokploy deploy, then tag `v0.2.0` (owner's go-ahead).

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
- [ ] All PRs merged and `v0.2.0` tagged

## Standing

- `master` = 6fd0517 (PR #8: proto workspace live, excluded from generated projects). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it. PR #8 needs no release tag: generated projects are unchanged.
- Generated projects cannot run `copier update`: the template ships no answers file. Parked in [IDEAS.md](IDEAS.md).
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- Round 2 pushed as stacked PRs, each based on the previous: #9 plan (`docs/fix-plan-round-2`) → #10 A1 → #11 A2 → #12 A3 → #13 A4 → #14 C1 → #15 C2 → #16 C3 → #17 C4 → #18 C5 → #19 C6 → #20 A5 → #21 B1 → #22 B2 → #23 D1 (`fix/dokploy-compose`, which also carries the proto logs). Suite green at the tip (8cae9fe), both auth modes.
- Owner to accept at PR review: DEC-010 (project endpoints also commit before the response) and DEC-011 (in-memory rate-limit fallback instead of DEC-008's `swallow_errors`, which does not work in slowapi 0.1.10).

## Waiting on

- Owner: merging PRs #9 → #23 (see Next), and the real Dokploy deploy before `v0.2.0`.
