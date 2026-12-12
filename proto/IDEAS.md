# Ideas — Djast

Protocol: `AGENTS.md` → "IDEAS.md protocol" (capture format, promote/reject lifecycle, milestone-completion sweep).

---

## Small fixes from the stage-1 review, for stage 2 (2026-12-12)
`auth.md`: `invalid_state` in a link flow lands on the login URL; `models.md`: the SQLite naive-time note covers ORM-set values only; the callback's `error` parameter has no `max_length`; `.dockerignore` comment says excluding migrations makes migrate a no-op; README/quickstart "before the first up" note sits after the up block; `ipv6=off` on the nginx resolver; callback tests for `account_inactive` and `oauth_failed`; the URL-override test's first assertion uses its own client. Also: should `migrate` run `alembic check` to catch uncommitted model changes (it may block deploys on autogenerate false positives)? From the review of 2026-12-12 02:35.

## Keep bound values out of database driver error text too (2026-12-04)
`hide_parameters` removes only SQLAlchemy's own listing of the values; a driver's message can still quote one. A stronger guarantee would need an error handler that scrubs the driver message before it is logged. Found by the B1 review (worklog 2026-12-04 11:15).

## Replace the Dokploy deploy with the owner's own deploy scripts (2026-12-12)
The owner may replace Dokploy with deploy scripts already used on their other projects. Parked because it is future work; DEC-023 dropped the real Dokploy deploy check for `v0.2.0` meanwhile.
