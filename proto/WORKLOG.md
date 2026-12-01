# Worklog — session handoff

Protocol: `AGENTS.md` → "WORKLOG.md protocol" (write moments, exact entry format, tags, rotation). Newest entry first, under the `---`.

---

## 2026-12-01 14:51 — Exclude workspace from generated projects; `make dev` builds HEAD [tags: workspace, template]
**Done:** `copier.yml` excludes `/AGENTS.md`, `/CLAUDE.md`, `/proto`; `Makefile` `dev` passes `--vcs-ref=HEAD`, since Copier builds the latest tag by default. Verified by generating at HEAD before (leaked) and after (clean). DEC-001, DEC-002 recorded; `copier update` gap and empty `.git/` leak parked in `proto/IDEAS.md`. `CHANGELOG.md` 01-12-26.
**Open state:** Branch `chore/proto-framework` not pushed, no PR yet — awaiting owner.
**Focus:** No Milestone defined yet; workspace setup was a direct owner request.
**Commits:** (this commit)

## 2026-12-01 14:48 — Project initialized with proto-init [tags: workspace]
**Done:** ProtoFramework v2.0.0 scaffolded (modules: architecture, working-docs). Context filled from: interview + codebase scan + OpenViking project card.
**Open state:** Milestone undefined (owner). Owner calls listed in STATE → Waiting on. `architecture.md` data-model sketch partial. Workspace not yet excluded from generated projects (next commit).
**Commits:** (init commit)
