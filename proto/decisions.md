# Decisions Log — Djast

Protocol: `AGENTS.md` → "Decisions protocol" (`DEC-###` numbering, freeze rules, entry format, rotation). Newest entry first, under the `---`.

---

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
