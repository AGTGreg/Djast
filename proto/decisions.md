# Decisions Log — Djast

Protocol: `AGENTS.md` → "Decisions protocol" (`DEC-###` numbering, freeze rules, entry format, rotation). Newest entry first, under the `---`.

---

## DEC-005 — Release tags follow semantic versioning (2026-12-01)
**Status:** standing
**Decision:** Release tags are `vMAJOR.MINOR.PATCH`. Before 1.0, MINOR goes up for features or for changes that generated projects must act on, and PATCH for fixes only. The tag goes on `master` after the PR merges; steps in `AGENTS.md` → "Working on the code".
**Why:** Copier picks the latest tag by version order, so tags need a scheme it can sort; `v0.1.0` already follows this form. The agent proposed it in the 2026-12-01 integration audit; the owner approved it.
**Alternatives considered:** Date-based tags. Not chosen: they say nothing about whether an update needs action in a generated project.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-004 — Proto's plain-language rules govern answers in this project (2026-12-01)
**Status:** standing
**Decision:** The plain-language block in `AGENTS.md` decides how agents answer the owner here: plain full English sentences, direct answers under 50 words, a confidence percentage on every answer. In this project it replaces the global 150-word answer rule and the terse "caveman" output mode.
**Why:** Owner's decision: proto's rules are better defined and battle-tested.
**Alternatives considered:** Keep the global 150-word rule and caveman mode — rejected by the owner.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-003 — Changes are recorded in the worklog; the root CHANGELOG is removed (2026-12-01)
**Status:** standing
**Decision:** The root `CHANGELOG.md` is deleted. Every change is recorded in `proto/WORKLOG.md` per the worklog protocol, with detail in commit messages and `DEC-###` entries. The generated project's own `{{ project_pascal }}/CHANGELOG.md` is unaffected.
**Why:** Owner's decision: the proto worklog is the single record of changes. The old entries stay readable in git history and in the `v0.1.0` tag.
**Alternatives considered:** Keep `CHANGELOG.md` as public release notes next to the worklog — rejected by the owner. If users need release notes, GitHub Release notes on each tag can carry them without a file in the repo.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-002 — Proto workspace lives on master, excluded from generated projects by Copier (2026-12-01)
**Status:** standing
**Decision:** `AGENTS.md`, `CLAUDE.md` and `proto/` are committed on `master` and listed root-anchored in `copier.yml` → `_exclude` as `/AGENTS.md`, `/CLAUDE.md`, `/proto`.
**Why:** The record stays next to the code on every branch, and no generated project receives it. Verified on 2026-12-01 by generating at HEAD before the change (workspace leaked) and after (gone; `MyProject/` identical to the v0.1.0 output apart from generated secrets). The root anchor is required: an unanchored `CLAUDE.md` would also strip `{{ project_pascal }}/CLAUDE.md`. `/proto` takes no trailing slash: `/proto/` left an empty `proto/` folder in every generated project. Consequence: the workspace is public on GitHub, so nothing client-specific or secret goes in it (hard rule in `AGENTS.md`).
**Alternatives considered:** The workspace on a dev branch only, with `master` as the clean template — rejected in DEC-001.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-001 — One branch per change, PR to master, releases as tags; no dev branch (2026-12-01)
**Status:** standing
**Decision:** Every fix or feature gets its own branch off `master` and merges through a PR. There is no long-lived dev branch. A release is a version tag on `master`; `v0.1.0` = 565de36.
**Why:** `master` is what Copier ships, so it needs a release gate, and a tag is one: `copier copy` builds from the latest tag by default (verified 2026-12-01 — output "Copying from template version 0.1.0"), so merged but untagged work reaches no new project. A dev branch would add a second merge step for a single maintainer. What would change our mind: several maintainers needing a shared integration branch.
**Alternatives considered:** A dev branch carrying the proto workspace, with `master` as the clean template. Rejected: git cannot keep files on one branch through merges — every release merge would carry the workspace into `master` or hit modify/delete conflicts.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._
