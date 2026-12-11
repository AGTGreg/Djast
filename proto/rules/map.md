# The map: what each file holds and how it changes

Framework-owned (proto-update replaces this file). Read it when you are unsure where something belongs.

Only two of the framework's files sit at the repo root: `AGENTS.md` (the rules of operation, read natively by AGENTS.md-aware harnesses) and `CLAUDE.md` (a shim holding the import `@AGENTS.md`, which Claude Code expands). Everything else lives in `proto/`.

| Path | Holds | How it changes |
|---|---|---|
| `AGENTS.md` | Rules of operation only, including how to build, test and run the project | All other project knowledge belongs in `proto/`, never here |
| `CLAUDE.md` | Shim: the import `@AGENTS.md`, nothing else | Never holds content of its own |
| `proto/STATE.md` | One-screen position: Next, Goal, Roadmap, Milestone, Standing, Waiting on | Rewrite in place; never grows, never archives |
| `proto/IDEAS.md` | Parked out-of-scope ideas | Park cheaply; delete on promote or reject; swept when a Milestone completes |
| `proto/WORKLOG.md` | Session-handoff journal | Newest first; past entries never change; rotates into `proto/archives/` at 500 lines |
| `proto/memory/` | Durable facts plus the `MEMORY.md` index | Update, merge or delete fact files; index capped at 25 lines |
| `proto/decisions.md` | Numbered decision record (`DEC-###`) | Newest first; later edits only to Status and Looking back; numbers never reused; rotates like the worklog |
| `proto/connections.md` | Systems reachable from this workspace | Edit rows in place; stamp Verified when you confirm one (`proto/rules/connections.md`) |
| `proto/context/` | Dated snapshots of project state (if a module installed them) | Replace wholesale; re-stamp date and source |
| `proto/mirrors/` | Copies of artifacts that run in external systems, plus `register.md` | Created with the first mirror; changed per `proto/rules/mirrors.md` |
| `proto/docs/` | Long-form working documents (if the module is installed) | Add per the working-docs rules; mark superseded, never delete |
| `proto/archives/` | Rotated worklog and decision entries | Write-once; only rotation adds files |
| `proto/bin/`, `proto/hooks/`, `proto/rules/` | The framework's scripts, git hook and on-demand rules | Framework-owned; only proto-init and proto-update change them |
| `.claude/settings.json` | Claude Code session hooks (only if the owner switched them on) | proto-init adds the proto entries; everything else in the file is the owner's |
| `proto/VERSION` | The ProtoFramework version this workspace runs | Only proto-init and proto-update change it |
