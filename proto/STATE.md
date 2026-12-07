# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-07

## Next

1. Owner: go to push `docs/move-to-root` and open its PR (user docs to the repo root, DEC-015).
2. Owner: the real Dokploy deploy of a project generated from `master`.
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

- `master` = e58e423: round 2 merged (PR #24 carried #10–#23, 79c48ca), the models docs examples (PR #25), the refresh-token reuse fix (PR #26, DEC-012), then social login linking and email case (PR #27, DEC-013, DEC-014). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it until `v0.2.0` is tagged.
- Generated projects cannot run `copier update`: the template ships no answers file. Parked in [IDEAS.md](IDEAS.md).
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-010 (commit before the response) and DEC-011 (in-memory rate-limit fallback) merged with round 2.
- `docs/move-to-root`: Djast's user documentation moved to the repo root; generated projects link to it at their commit (DEC-015). Suite green; not pushed.

## Waiting on

- Owner: go to push `docs/move-to-root`.
- Owner: the real Dokploy deploy before `v0.2.0`.
