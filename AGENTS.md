# Djast

FastAPI for Django developers: an open-source web framework, distributed as a Copier template.

<!-- proto:begin orient@1.10.0 -->
## Orient yourself (the read ladder)

**Sub-agents skip all protocols.** A sub-agent dispatched for a specific task ignores this file's protocols: do the task from the context in your prompt, report back, write nothing to `proto/`, commit nothing. The main session is the sole scribe of the record — sub-agent results are logged by the session that dispatched them.

The `proto/` directory is the project's operational record. One session writes it at a time — a second concurrent session stays read-only or works in its own git worktree (git then surfaces conflicts instead of silently losing them).

**Session start — one command** (no shell available → read the same files with the same line limits):

```bash
cat proto/STATE.md proto/memory/MEMORY.md && head -n 20 proto/WORKLOG.md && head -n 4 proto/context/*.md 2>/dev/null
```

The limits are guaranteed by the protocol caps (STATE ≤ ~60 lines, memory index ≤ 25 lines, worklog entries ≤ 12 lines, context stamps on lines 1-3). If the top worklog entry looks truncated (no **Commits:** line), read the file.

**Escalate — read more exactly when a trigger fires, never before:**

| Trigger | Read |
|---|---|
| About to modify anything, or answering from current project state | The top entry's Open state; `proto/mirrors/register.md` if it exists |
| Resuming an existing workstream | `grep -n "<tag>" proto/WORKLOG.md proto/archives/worklog-*.md`, then the matching entries in full |
| A context snapshot bears on the task | That file in full; a stale or contradicted stamp → refresh it as part of your work |
| A memory index line is relevant to the task | That fact file |
| Deeper background (clients, strategy, other projects) | The knowledge sources in `proto/connections.md` |
<!-- proto:end orient -->

<!-- proto:begin state-protocol@1.5.0 -->
## STATE.md protocol (the position file)

`proto/STATE.md` answers, on one screen, "where does this project stand and what do I do first."

- **Rewrite in place — it never grows.** Narrative belongs in `proto/WORKLOG.md`, reasoning in `proto/decisions.md`, durable facts in `proto/memory/`. Overflow past ~60 lines means something belongs elsewhere.
- The **Milestone** section is the current stage's finish line: 3-7 must-land items, checked off as they land. Nothing optional lives there.
- **Focus rule — before starting any task, check it against the Milestone.** For work the agent proposes or infers: if it doesn't advance a milestone item, say so and propose parking it in `proto/IDEAS.md`; proceed only on the owner's explicit "do it anyway". A direct owner instruction is its own authorization — state the milestone impact in one line and proceed.
- All milestone items checked → propose the stage transition to the owner: a draft of the next Milestone, the Roadmap position update, and the `proto/IDEAS.md` sweep (per idea: promote or delete — owner decides). Update STATE only after the owner confirms.
- Refresh STATE before ending any session that moved the project (see the session-close checklist).
- Honour the roadmap position: don't start later-stage work without the owner's explicit go-ahead.
- A stale `STATE.md` is a bug — correcting it precedes all other work.
<!-- proto:end state-protocol -->

<!-- proto:begin ideas-protocol@1.8.0 -->
## IDEAS.md protocol (the parking lot)

- An idea that surfaces mid-task and is out of scope → add a 2-4 line entry to `proto/IDEAS.md` and keep working. Capture must stay this cheap, or it won't happen.
- Entry format: `## <the idea, one line> (YYYY-MM-DD)` plus 1-2 lines — why parked, where it came from (worklog date / `DEC-###`).
- Curated, not append-only: every entry is eventually **promoted** (into the Milestone or the task tracker — then deleted here) or **rejected** (deleted, one-line worklog note).
- Reviewed at every milestone completion — not every session. Parked ideas resurface when re-planning, not as daily noise.
- The sweep is a proposal: the agent recommends promote/reject per idea; the owner decides.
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

- Generate a throwaway test instance from the current branch: `make dev` (writes `/tmp/djast-dev/MyProject`). Edit the template, never the generated copy — the next `make dev` deletes it.
- Run it: `cd /tmp/djast-dev/MyProject && docker compose up --build`
- Test it in both auth modes (a pytest process runs under one mode only):
  `docker compose exec app python -m pytest`
  `docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest`
- Postgres-backed test run and fixture rules: `docs/testing.md`.
- Release: tags follow `vMAJOR.MINOR.PATCH`. Before 1.0, bump MINOR for features or for changes that generated projects must act on, and PATCH for fixes only (DEC-005). After the PR merges:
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

<!-- proto:begin worklog-protocol@1.10.0 -->
## WORKLOG.md protocol (deterministic — follow exactly)

`proto/WORKLOG.md` is the session-handoff journal. Newest entry first, directly under the `---` marker.

**READ:** per the orient ladder — the top entry at session start, tag-grep (`proto/WORKLOG.md` + `proto/archives/worklog-*.md`) when resuming a workstream. Never rely on the top entry alone when resuming older work.

**WRITE — append an entry at each of these moments, no exceptions:**
1. A unit of work is committed (one entry per commit or coherent commit group).
2. Work stops half-finished — blocked, deferred, or session ending mid-task.
3. A session ends after doing anything beyond reading.
Pure Q&A/reading sessions write nothing.

**Entry format (exact):**

```markdown
## YYYY-MM-DD HH:MM — <topic, one line> [tags: <task-ids and slugs>]
**Done:** what changed, with file paths.
**Open state:** half-finished / pending / awaiting-someone items. "None" if clean.
**Focus:** <only when the session did NOT advance the Milestone — one line on why>
**Commits:** <short hashes, or "none">
```

Timestamps are local time. The next action lives in `proto/STATE.md` → Next, not here — entries record what happened, STATE points forward.

- Tags: task-tracker IDs (`#123`, if the project has a tracker) plus slugs from the fixed list in this file's "Worklog tags" section (outside the proto blocks — it is project data, not protocol). Add a new slug only when a new workstream is born, and add it to that section in the same commit.
- Name any decision an entry enacts, informs, or contradicts by its `DEC-###` number.
- Max 12 lines per entry. Details belong in commit messages and files, not the worklog.
- **Open state MUST name any mirror in `proto/mirrors/` edited but not yet deployed to the live system, and any change not yet verified.** That is the single most important line in the file.

**ROTATION — hard cap 500 lines:**
- After appending, run `wc -l proto/WORKLOG.md`. If > 500: cut the oldest entries (keep at least the 10 newest) into `proto/archives/worklog-YYYY-MM.md` (append if the month's file exists), so WORKLOG.md drops under 300 lines. Do it in the same commit as the entry that breached the cap.
- Archived entries keep their exact format — the grep in READ covers `proto/archives/` so nothing becomes unsearchable.
<!-- proto:end worklog-protocol -->

<!-- proto:begin decisions-protocol@1.8.0 -->
## Decisions protocol (proto/decisions.md)

Record of meaningful decisions and why — capture the *why*, not just the *what*. Newest entry first, directly under the `---` marker, same order as the worklog.

- Every entry takes the next free `DEC-###` number. Numbers are permanent and survive rotation — find the highest with `grep -h "^## DEC-" proto/decisions.md proto/archives/decisions-*.md | sort -V | tail -1`.
- Past entries are frozen, with two exceptions: the **Status** line (when a decision is later replaced or withdrawn) and the **Looking back** line (filled once the real-world result is known). A change of mind is a fresh entry naming the one it replaces.
- Rotation: same scheme as the worklog — a new entry pushes the file past 500 lines → move the oldest entries (bottom of the file; keep at least the 10 newest) into `proto/archives/decisions-YYYY-MM.md`, in the same commit.

**Entry format (exact):**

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

<!-- proto:begin memory-protocol@1.10.0 -->
## Repo-local memory protocol (deterministic — follow exactly)

Durable facts live in `proto/memory/` **inside this repo** — never in the global `~/.claude` auto-memory (it must stay empty of this project's content).

**READ:**
- At session start (orient ladder, session-start command): `proto/memory/MEMORY.md` in full — it is the index, one line per fact.
- Read a fact file's body only when its index line is relevant to the current task. Write index lines so that this decision is makeable from the line alone.

**WRITE — a fact qualifies only if ALL three are yes:**
1. Will it matter in a future session? (Session narrative → `proto/WORKLOG.md`; one-off details → commit message.)
2. Is it NOT already derivable from repo files, git history, or the knowledge sources in `proto/connections.md`? (No duplication — the repo documents itself.)
3. Is it stable? (State that changes week-to-week → `proto/STATE.md`, `proto/context/`, or the worklog, not memory.)

**WRITE — triggers, all in the same commit as the related work:**
1. New qualifying fact learned (an instruction from the owner, a discovered constraint, a gotcha that cost time) → **first grep the index for an existing fact covering it**; update that file if found, else create a new one + index line.
2. A fact changed → update the fact file (never a second file on the same subject).
3. A fact invalidated → delete the file AND its index line.

**Fact-file format (exact):**
- Filename = kebab-case slug, same as frontmatter `name`.
- Frontmatter: `name`, `description` (one line, carries the read/skip decision), `metadata.type`: `project` | `feedback` | `reference`.
- Body ≤ 20 lines, ends with a `**How to apply:**` line; cross-link related facts with `[[name]]`.

**CAP:** index ≤ 25 fact lines. When exceeded: merge overlapping facts (types `project`/`feedback` first), delete anything failing the qualification test today, same commit. Memory is a working set, not an archive — history lives in git.
<!-- proto:end memory-protocol -->

<!-- proto:begin mirrors-lifecycle@1.4.0 -->
## Mirrors protocol (artifacts living in external systems)

`proto/mirrors/` holds the latest known copies of artifacts whose live version exists in an external system this repo cannot see or deploy to (cloud routine prompts, hosted agent configs, third-party workflow definitions).

The directory is created on demand: when the project's first such artifact appears, create `proto/mirrors/` with the artifact's file plus a `register.md` table (Mirror file | Live system | Deployed by | Verified) and keep the table current.

Lifecycle of a change — follow exactly:
1. Edit the mirror file in `proto/mirrors/` (and any affected `proto/context/` summary).
2. Commit + WORKLOG entry with **Open state: "edited, NOT deployed to live system yet"**.
3. A human deploys it to the live system (paste, upload, configure).
4. The change is verified live (dry-run or first real run observed).
5. WORKLOG entry closing the open state.

Never claim a mirrored change is "deployed" — only "edited" until steps 3–4 are confirmed. If live behaviour contradicts a mirror file, the live version has drifted: get the current live version and re-sync the mirror before editing anything.
<!-- proto:end mirrors-lifecycle -->

<!-- proto:begin connections-protocol@1.8.0 -->
## Connections protocol (proto/connections.md)

Registry of the systems reachable from this workspace — task trackers, knowledge bases, APIs, servers.

- **Mechanism** column values: `mcp` (MCP server) · `script` (code hitting an API) · `cli` (authenticated CLI) · `export` (dump pipeline) · `not yet connected`.
- **Verified** = the date the connection was last confirmed working. Stamp it whenever you rely on a row; a row without a recent date is a claim, not a fact.
- Record credential *locations*, never values.
<!-- proto:end connections-protocol -->

<!-- proto:begin session-close-checklist@1.7.0 -->
## Before ending a session (checklist)

1. WORKLOG entry appended (with a **Focus:** line if the session didn't advance the Milestone)? Required if anything beyond reading happened.
2. `proto/STATE.md` still true? If the position moved → rewrite it (Next, Milestone checkboxes, Standing, Waiting on, As-of date).
3. Record kept? New decisions → `DEC-###` entries; results now known → "Looking back" filled; out-of-scope ideas → `proto/IDEAS.md`; durable facts → `proto/memory/` (qualification test).
4. Externals flagged? Any `proto/mirrors/` edit pending deployment named in Open state; any stale `proto/context/` snapshot refreshed or flagged.
5. Everything committed? No orphan changes in the tree.
<!-- proto:end session-close-checklist -->

<!-- proto:begin change-discipline@2.0.0 -->
## The map: what each file holds and how it changes

Everything below sits inside `proto/` — the project's operational record, separated from the codebase at the root. Only two files live at the root: `AGENTS.md` (this file — the rules of operation, read natively by AGENTS.md-aware harnesses) and `CLAUDE.md` (a shim holding the import `@AGENTS.md`, which Claude Code expands).

**Ownership rule:** the proto blocks in this file (`<!-- proto:begin … -->` … `<!-- proto:end … -->`) are framework-owned — never edit inside the markers; proto-update replaces block interiors wholesale. Project customizations live outside the markers, and on any conflict the text outside the markers wins.

| Path | Holds | How it changes |
|---|---|---|
| `AGENTS.md` | Rules of operation only — including how to build/test/run the project | All other project knowledge belongs in `proto/`, never here |
| `CLAUDE.md` | Shim: the relative import `@AGENTS.md`, nothing else | Framework-owned; Claude Code expands the import. Never holds content of its own |
| `proto/STATE.md` | One-screen position: Next / Goal / Roadmap / Milestone / Standing / Waiting on | Rewrite in place. Never grows, never archives |
| `proto/IDEAS.md` | Parked out-of-scope ideas | Curate: park cheaply, delete on promote/reject. Swept at milestone completion |
| `proto/WORKLOG.md` | Session-handoff journal | Newest-first. Past entries immutable — correct via a new entry. Rotates into monthly archives at the 500-line cap |
| `proto/memory/` | Durable repo facts + `MEMORY.md` index | Curate: update, merge, or delete fact files. Index capped at 25 lines |
| `proto/decisions.md` | Numbered decision record (`DEC-###`) | Newest-first, like the worklog. Later edits only **Status** and **Looking back**. Numbers never recycled. Rotates like the worklog |
| `proto/connections.md` | Registry of systems reachable from this workspace | Edit rows in place; stamp the Verified date whenever you confirm one |
| `proto/context/` | Project state snapshots (stamped with date + source) | Replace wholesale; re-stamp date + source |
| `proto/mirrors/` | Copies of externally-living artifacts + `register.md` | Created with the first mirror; sync per the mirrors lifecycle |
| `proto/docs/` | Long-form working documents (if the module is installed) | Add per the working-docs rules; mark superseded, never delete |
| `proto/archives/` | Rotated worklog and decision entries | Write-once; only rotation adds files here |
| `proto/VERSION` | The ProtoFramework version this workspace was initialized with | Only proto-init / proto-update touch it |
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
