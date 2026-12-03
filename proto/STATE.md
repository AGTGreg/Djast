# STATE — Djast

> Protocol: `AGENTS.md` → "STATE.md protocol". One screen, rewritten in place — history lives in [WORKLOG.md](WORKLOG.md), reasoning in [decisions.md](decisions.md).

**As of:** 2026-12-03

## Next

The owner reviews [the round 2 fix plan](docs/djast-fix-plan-2026-12.md), answers its decisions D1–D6, and defines the first Milestone. The agent proposed a draft: Stages A–D of the plan, then `v0.2.0`.

## Goal

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

## Roadmap position

No stages.

## Milestone

- [ ] <!-- TODO --> Owner to define.

## Standing

- `master` = 6fd0517 (PR #8: proto workspace live, excluded from generated projects). Latest release: `v0.1.0` = 565de36; `copier copy gh:AGTGreg/Djast` builds from it. PR #8 needs no release tag: generated projects are unchanged.
- Generated projects cannot run `copier update`: the template ships no answers file. Parked in [IDEAS.md](IDEAS.md).
- Known framework defects from a downstream project are triaged in [djast-fix-plan-2026-12.md](docs/djast-fix-plan-2026-12.md): re-checked 2026-12-03 (template code unchanged since `c89aadf`).
- DEC-006 (stop shipping `CLAUDE.md`/`CHANGELOG.md`) is decided but not built: `AGENTS.md` still describes the old rule until task A1 lands.
- Branch `docs/fix-plan-round-2` (plan, DEC-006, record commits) is local only: not pushed, no PR.

## Waiting on

- Owner: the plan review, decisions D1–D6, the first Milestone, and whether to push `docs/fix-plan-round-2` and open a PR.