# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-01

## Next

Push `chore/proto-framework` and open its PR to `master` (owner's go-ahead), then the owner defines the first Milestone below.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

No stages.

## Milestone

- [ ] <!-- TODO --> Owner to define.

## Standing

- `master` = 565de36 (PR #7, taskiq pin), tagged `v0.1.0` on 2026-12-01 — the first release tag. `copier copy gh:AGTGreg/Djast` now builds from it.
- Generated projects cannot run `copier update`: the template ships no answers file. Parked in [IDEAS.md](IDEAS.md).
- Known open framework defects are tracked in OpenViking, `viking://resources/djast/djast-framework-traps.md` §10 (snapshot 2026-10-23, not re-verified against the code).

## Waiting on

- Owner: the first Milestone.
- Owner: whether the two git-ignored plan files at the repo root (`djast-fix-plan.md`, `djast-framework-repairs.md`) move into `proto/docs/`. They are ignored on purpose today, and this repo is public.
- Owner: the memory protocol says global auto-memory holds nothing for this project, but `~/.claude/projects/-home-greg-Projects-Djast/memory/` holds two facts (Docker-only commands, no Co-Authored-By). Both are now hard rules in `AGENTS.md` — delete the global copies?
- Owner: the plain-language block (answers under 50 words with a confidence percentage, overrides terse modes) conflicts with the global 150-word rule and caveman mode. Keep it, or override it outside the proto markers?
