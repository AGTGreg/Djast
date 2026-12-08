# Ideas — Djast

Protocol: `AGENTS.md` → "IDEAS.md protocol" (capture format, promote/reject lifecycle, milestone-completion sweep).

---

## A "connect a provider" flow for logged-in users (approach B) (2026-12-07)
A logged-in user links Google or GitHub from their settings, so linking no longer depends on matching emails. Parked as the larger alternative to DEC-013: a new endpoint plus frontend work in every project.

## The admin's new-record form does not prefill column defaults (2026-12-08)
`DetailScreen.tsx` starts every field of a new record empty and never reads `field.default`, so a boolean with `default=True` (`User.is_active`, `EmailAddress.primary`) shows unchecked and saves `False`. Needs a frontend change and rebuild. Found while fixing callable defaults (worklog 2026-12-08).

## Keep bound values out of database driver error text too (2026-12-04)
`hide_parameters` removes only SQLAlchemy's own listing of the values; a driver's message can still quote one. A stronger guarantee would need an error handler that scrubs the driver message before it is logged. Found by the B1 review (worklog 2026-12-04 11:15).
