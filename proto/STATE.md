# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-04

## Next

1. Read the B2 review (run `wf_a6b57e6d-41a`) and the A5 review (run `wf_5b11ca93-d73`) results; fix forward any upheld finding on its branch and merge up.
2. Merge `fix/sql-echo-params` into `fix/rate-limit-fail-open` with `--no-ff`, regenerate (`make dev`), run the full suite in both auth modes.
3. D1 (Dokploy compose file) per [the plan](docs/djast-fix-plan-2026-12.md), on a branch stacked on `fix/rate-limit-fail-open`.
4. Check `gh auth status` (AGTGreg), push every branch, open the stacked PRs (base = previous branch). Do not tag `v0.2.0`.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

No stages.

## Milestone

Round 2 fixes ([plan](docs/djast-fix-plan-2026-12.md)), set by the owner 2026-12-03.

- [x] Stage A: generation, env files, docs, commit timing (A1–A5)
- [x] Stage B: SQL echo and logged parameters, rate limits with Redis down (B1–B2)
- [x] Stage C: admin patches, API docs switch, smoke test list (C1–C6)
- [ ] Stage D: Dokploy compose file, verified by a real Dokploy deploy (D1)
- [ ] All PRs merged and `v0.2.0` tagged

## Standing

- `master` = 6fd0517 (PR #8: proto workspace live, excluded from generated projects). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it. PR #8 needs no release tag: generated projects are unchanged.
- Generated projects cannot run `copier update`: the template ships no answers file. Parked in [IDEAS.md](IDEAS.md).
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- Round 2 done on local stacked branches, not pushed: A1–A5, B1–B2, C1–C6. Stack from C3 up: `fix/admin-json-field` 30024f3 → `fix/admin-writes-no-500` f6b1cc6 → `feat/api-docs-switch` 14777cb → `test/smoke-list` 67c3613 → `fix/session-commit-timing` 70ccfb7 → `fix/sql-echo-params` 46d93b4 → `fix/rate-limit-fail-open` (B2 e921eb3 + logs). Branches below C3 unchanged.
- Owner to accept at PR review: DEC-010 (project endpoints also commit before the response) and DEC-011 (in-memory rate-limit fallback instead of DEC-008's `swallow_errors`, which does not work in slowapi 0.1.10).

## Waiting on

- Owner: merging the stacked PRs bottom-up with merge commits (no squash), and the real Dokploy deploy before `v0.2.0`.
