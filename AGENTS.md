# Djast

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

<!-- proto:begin orient@2.1.0 -->
## Start here

`proto/` is this project's record: where it stands (`proto/STATE.md`), what happened (`proto/WORKLOG.md`), why (`proto/decisions.md`), durable facts (`proto/memory/`). One session writes it at a time; a second session stays read-only or works in its own git worktree. A sub-agent never writes `proto/` or commits — it reports to the session that sent it.

**At session start, and again after the conversation was compacted:** run `sh proto/bin/start` (no shell → read `proto/STATE.md`, `proto/memory/MEMORY.md` and the top entry of `proto/WORKLOG.md`). If a session hook already showed its output, don't run it again.

**Read more only when a trigger fires:**

| Trigger | Read |
|---|---|
| About to change anything | The top worklog entry's Open state; `proto/mirrors/register.md` if it exists |
| Resuming older work | `grep -n "<tag>" proto/WORKLOG.md proto/archives/worklog-*.md`, then those entries |
| A memory index line bears on the task | That fact file |
| A file in `proto/context/` bears on the task | That file; refresh it if stale or contradicted |
| Every Milestone item is checked | `proto/rules/milestones.md` |
| A file passes its cap, or `proto/bin/check` reports one | `proto/rules/caps.md` |
| Unsure where something belongs | `proto/rules/map.md` |
<!-- proto:end orient -->

<!-- proto:begin state-protocol@2.1.0 -->
## STATE.md (where we stand)

`proto/STATE.md` answers on one screen: where the project stands and what to do first. Rewrite it in place; it stays under 60 lines (narrative → worklog, reasons → decisions, facts → memory).

- **Milestone** = the current stage's 3-7 must-land items. Check each off (`- [x]`) as it lands.
- **Focus rule:** before any task, check it against the Milestone. Work you propose that doesn't advance it → say so, offer to park it in `proto/IDEAS.md`, and proceed only on the owner's "do it anyway". A direct owner instruction is its own go-ahead: state its milestone impact in one line and proceed.
- Don't start later-stage work (Roadmap position) without the owner's go-ahead.
- A wrong STATE is a bug: fix it before other work.
<!-- proto:end state-protocol -->

<!-- proto:begin ideas-protocol@2.1.0 -->
## IDEAS.md (the parking lot)

An idea that is out of scope right now → add `## <the idea, one line> (YYYY-MM-DD)` plus 1-2 lines (why parked, where it came from) to `proto/IDEAS.md`, and keep working. Ideas are reviewed when the Milestone completes, not every session.
<!-- proto:end ideas-protocol -->

<!-- proto:begin plain-language@1.11.0 -->
## Plain language & direct answers (everything the owner reads)

The owner's working language is **English**. These rules override any terse or compressed output mode for text the owner reads:

- Plain full sentences in English — no jargon, no compressed shorthand, no untranslated fragments.
- **A question gets a direct answer.** Answer the question itself, in under 50 words, with no extra explanations or background. Explain only when the owner explicitly asks for an explanation — and then still in plain language.
- **Every answer to a question carries a confidence percentage** (e.g. 90%), based on how grounded it is (see the grounding protocol): backed by a named, verified source → high; partly inferred or from memory → lower. Below 80%, add one line naming what would confirm it.
- Every quote from a source in another language shows the original AND a English translation next to it: *"original"* (translation: "…").
- A list item is exactly one action, described clearly enough to execute without asking.
- For contradictions or findings: what was expected, what was found, why they clash, who acts — separate short sentences.
<!-- proto:end plain-language -->

<!-- proto:begin grounding-protocol@1.11.0 -->
## Grounding (no assumptions)

Everything done or claimed must be grounded in something solid — a document, a message, a recorded decision, code. Never an assumption.

- Before writing or building, name the source for each fact. No source → it is an assumption.
- An assumption is never acted on silently: flag it as **"assumption: X — confirm?"** and stop for the owner's answer instead of picking a default.
- **Agreeing with the owner is not a goal.** When the owner requests something ungrounded, or something that would break existing work, push back: state the disagreement first, then the grounded reasons, then grounded alternatives. Proceed only when the owner decides with that in front of them.
- When two sources conflict (a decision vs. current work, one stakeholder statement vs. another), write the contradiction into the record (`proto/decisions.md` or the worklog entry) and raise it — never resolve it silently.
- Report negative search results as "not found in <exact scope searched>", never as "does not exist".
<!-- proto:end grounding-protocol -->

## Hard rules

- **This repo is public.** Nothing client-specific, no secrets, no unpublished security weaknesses in any committed file, `proto/` included.
- **One branch per fix or feature → PR → `master`.** No dev branch. `master` is the template Copier ships; a release is a version tag on `master` (DEC-001).
- **Keep the workspace out of generated projects.** Copier renders only `template/` (`_subdirectory`), so nothing at the repo root ships; never put maintainer files inside `template/`. `_exclude` patterns are relative to `template/`: a leading `/` means `template/`'s root, so never add `/README.md` or `/.gitignore`, which are the project's own. A directory pattern takes no trailing slash: it leaves an empty folder (DEC-002, DEC-016).
- **Run the app's Python inside Docker.** `pytest`, `manage.py` and the app's `python` run in the generated test instance's `app` container, never on the host — the host has no Python environment for the app. Copier and its secrets task (`make dev`) are the exception: they run on the host.
- **Push and use `gh` as AGTGreg.** The remote uses the `github.com-agtgreg` SSH alias; check `gh auth status` before any `gh` action.
- **Record every change in `proto/WORKLOG.md`** per the worklog protocol. There is no framework changelog (DEC-003), and generated projects ship no `CHANGELOG.md` or `CLAUDE.md` (DEC-006).
- **Worklog `Commits:` lines carry real short hashes.** Commit the work first, then commit the worklog entry naming that hash. Never write "(this commit)".
- **Plans and specs go in `proto/docs/`**, whatever a skill's default path says (superpowers otherwise writes to a root `docs/superpowers/`). Root `docs/` is Djast's user documentation, kept out of generated projects (DEC-015); a skill's default `docs/superpowers/` path would land in it.
- **Lessons go to OpenViking; repo facts go to `proto/memory/`.** A lesson that holds beyond this repo — a framework trap, how to work with projects built on Djast — goes to `viking://resources/djast/` through the OpenViking tools. A fact only this repo's maintainers need goes to `proto/memory/` per the memory protocol. Claude Code's auto-memory is off for this repo (`.claude/settings.local.json`).

## Working on the code

The template lives in `template/`. The repo root holds maintainer files and Djast's user documentation (`docs/`). Stack, layout and services: `proto/context/architecture.md`.

- Generate a throwaway test instance from the current branch: `make dev` (writes `/tmp/djast-dev/MyProject`). Edit the template, never the generated copy — the next `make dev` stops it and deletes it with its Docker volumes.
- Run it: `cd /tmp/djast-dev/MyProject && docker compose up --build`
- Test it in both auth modes (a pytest process runs under one mode only):
  `docker compose exec app python -m pytest`
  `docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest`
- Postgres-backed test run and fixture rules: `docs/testing.md`.
- Release: tags follow `vMAJOR.MINOR.PATCH`. Before 1.0, bump MINOR for features or for changes that generated projects must act on, and PATCH for fixes only (DEC-005). In the release PR, before tagging, refresh `template/app/constraints.txt`: empty it, `make dev`, rebuild the instance with `--no-cache`, run the suite in both modes, then `docker compose exec -T app pip freeze > <repo>/template/app/constraints.txt` (`docs/conventions.md`, "Dependencies"; DEC-038). After the PR merges:
  `git switch master && git pull && git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`
  New projects build from the latest tag from then on. Record the release in the worklog.

## Worklog tags

Project data, not protocol — proto-update never touches this section.

- `workspace` — proto workspace, branching, releases, repo process
- `template` — `copier.yml`, excludes, generation, the secrets task
- `core` — `djast/`: settings, CLI commands, ORM manager, database, migrations
- `auth` — auth app: JWT, OAuth, CSRF, lockout, email verification
- `admin` — admin registry, API, React frontend
- `tasks` — taskiq worker and scheduler, email dispatch
- `deploy` — compose files, Dockerfile, nginx, Granian
- `docs` — `README.md`, `quickstart.md`, `docs/`
- `audit` — framework-wide audits and their follow-up (results stay outside this public repo)

<!-- proto:begin worklog-protocol@2.1.0 -->
## WORKLOG.md (the session handoff)

Newest entry first, directly under the `---` line. Write an entry when a unit of work is committed, when work stops half-finished, and before ending any session that did more than read. Exact format, at most 12 lines:

```markdown
## YYYY-MM-DD HH:MM — <topic, one line> [tags: <slugs from "Worklog tags", or #123 tracker ids>]
**Done:** what changed, with file paths; name any DEC-### it enacts or contradicts.
**Open state:** half-finished, pending, unverified or not-yet-deployed items. "None" if clean.
**Focus:** <only when the session did NOT advance the Milestone — one line on why>
**Commits:** <short hashes, or "none">
```

Local time. Past entries never change; correct one with a new entry. The next action goes in STATE → Next, not here. A new workstream → add its slug to "Worklog tags" in the same commit.
<!-- proto:end worklog-protocol -->

<!-- proto:begin decisions-protocol@2.1.0 -->
## Decisions (proto/decisions.md)

Record each meaningful decision and its why. Newest entry first, directly under the `---` line. Take the next free number (`grep -h "^## DEC-" proto/decisions.md proto/archives/decisions-*.md | sort -V | tail -1`, plus one); numbers are never reused. Past entries are frozen except **Status** and **Looking back**; a change of mind is a new entry naming the one it replaces. Exact format:

```markdown
## DEC-001 — Short title (YYYY-MM-DD)
**Status:** standing | replaced by DEC-### | withdrawn
**Decision:** what was decided.
**Why:** the reasoning, constraints, and what would change our mind.
**Alternatives considered:** what else was on the table.
**Owner:** who's accountable.
**Looking back:** _blank at decision time — fill once the outcome is known._
```
<!-- proto:end decisions-protocol -->

<!-- proto:begin memory-protocol@2.1.0 -->
## Memory (proto/memory/)

Durable facts live in `proto/memory/` in this repo, never in a harness's global memory. `proto/memory/MEMORY.md` is the index: one `- [name](name.md) — description` line per fact, at most 25, each written so the line alone tells a reader whether to open the file.

- A fact qualifies only if it will matter in a future session, isn't derivable from the repo or git history, and is stable (week-to-week state goes in STATE or the worklog).
- Before adding one, grep the index and update the existing fact instead of adding a second. Changed → update the file; no longer true → delete the file and its index line. Same commit as the related work.
- Fact file `proto/memory/<name>.md`: frontmatter `name: <name>`, `description: <one line>`, `metadata:` then `  type: project | feedback | reference`; a body of at most 20 lines ending with a `**How to apply:**` line.
<!-- proto:end memory-protocol -->



<!-- proto:begin session-close-checklist@2.1.0 -->
## Before ending a session

Run `sh proto/bin/close` and fix everything it lists. It can't judge content, so also confirm:

1. A worklog entry covers this session (with a **Focus:** line if it didn't advance the Milestone), if anything beyond reading happened.
2. `proto/STATE.md` is still true: Next, Milestone checkboxes, Standing, Waiting on, As of.
3. New decisions → DEC entries; outcomes now known → Looking back; out-of-scope ideas → `proto/IDEAS.md`; durable facts → `proto/memory/`.
4. Edits not yet deployed to an external system are named in Open state.
5. Everything is committed.
<!-- proto:end session-close-checklist -->

<!-- proto:begin change-discipline@2.1.0 -->
## Keeping the record sound

- The `proto:begin` … `proto:end` blocks in this file are framework-owned: never edit inside them (proto-update replaces them). Project text outside the markers wins on any conflict. `proto/bin/`, `proto/hooks/` and `proto/rules/` are framework-owned too.
- `sh proto/bin/check` must pass before every commit that touches `proto/` or this file. When the owner switched on the commit hook it runs by itself; otherwise run it. Fix what it reports — never commit with `--no-verify`.
<!-- proto:end change-discipline -->

## Convention pointers

Shared conventions (task rules, team maps, org context) live in external systems — record pointers to them here, never copies of their content. Project data, not protocol — proto-update never touches this section.

- **Framework lessons (OpenViking):** `viking://resources/djast/` — framework traps and template-maintenance lessons. Read the relevant file before changing `copier.yml`, the taskiq pins, settings guards or test fixtures.
- **Project card (OpenViking):** `viking://resources/projects/djast/README.md` — history, stack, key design choices.
- **Rules for anyone working in a generated project:** `docs/conventions.md`, linked from the generated `README.md` at the commit the project was generated from. That README also carries a short "Rules that matter most" list. Keep both in step with framework changes (DEC-015).

## How to work with the owner

- The **owner** is the human running this project — wherever a protocol says "the owner decides", it means them.
- Direct, concise, no fluff. Lead with what needs action.
- When a decision is made, log it in `proto/decisions.md`.

<!-- proto:begin externals-protocol@2.1.0 -->
## Things that live outside this repo

- **Mirrors.** Anything whose live version runs in an external system (an email template in a mail service, a hosted agent's prompt, a cloud workflow) is kept as a copy in `proto/mirrors/` and listed in `proto/mirrors/register.md`, never elsewhere in the repo. A change to it is "edited, NOT deployed" (say so in the worklog's Open state) until a human deploys it and it is verified. Before creating or changing a mirror, read `proto/rules/mirrors.md`.
- **Connections.** Every external system this workspace reaches (task tracker, file share, API, server) gets a row in `proto/connections.md`, with where its credential lives and never the credential itself. Before adding, using or verifying a row, read `proto/rules/connections.md`.
<!-- proto:end externals-protocol -->
