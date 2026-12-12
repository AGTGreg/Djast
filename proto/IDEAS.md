# Ideas — Djast

Protocol: `AGENTS.md` → "IDEAS.md protocol" (capture format, promote/reject lifecycle, milestone-completion sweep).

---

## Keep bound values out of database driver error text too (2026-12-04)
`hide_parameters` removes only SQLAlchemy's own listing of the values; a driver's message can still quote one. A stronger guarantee would need an error handler that scrubs the driver message before it is logged. Found by the B1 review (worklog 2026-12-04 11:15).

## Replace the Dokploy deploy with the owner's own deploy scripts (2026-12-12)
The owner may replace Dokploy with deploy scripts already used on their other projects. Parked because it is future work; DEC-023 dropped the real Dokploy deploy check for `v0.2.0` meanwhile.
