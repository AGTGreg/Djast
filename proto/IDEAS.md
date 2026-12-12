# Ideas — Djast

Protocol: `AGENTS.md` → "IDEAS.md protocol" (capture format, promote/reject lifecycle, milestone-completion sweep).

---

## Serve SPA index.html with `Cache-Control: no-cache` (2026-12-12)
`SPAStaticFiles` and the shipped nginx send no cache header for `index.html`, so a browser can keep an old copy after a redeploy and ask for hashed chunks that no longer exist (the admin page stays blank). Seen during the Task 2.5 browser check; not in the round-3 plan.

## Small fixes from the stage-1 review, for stage 2 (2026-12-12)
`auth.md`: `invalid_state` in a link flow lands on the login URL; `models.md`: the SQLite naive-time note covers ORM-set values only; the callback's `error` parameter has no `max_length`; `ipv6=off` on the nginx resolver; callback tests for `account_inactive` and `oauth_failed`; the URL-override test's first assertion uses its own client. From the review of 2026-12-12 02:35; the `alembic check` question was settled by DEC-029. The `.dockerignore` comment and the README/quickstart note order were folded into stage-2 Tasks 2.31 and 2.29.

## Keep bound values out of database driver error text too (2026-12-04)
`hide_parameters` removes only SQLAlchemy's own listing of the values; a driver's message can still quote one. A stronger guarantee would need an error handler that scrubs the driver message before it is logged. Found by the B1 review (worklog 2026-12-04 11:15).

## Replace the Dokploy deploy with the owner's own deploy scripts (2026-12-12)
The owner may replace Dokploy with deploy scripts already used on their other projects. Parked because it is future work; DEC-023 dropped the real Dokploy deploy check for `v0.2.0` meanwhile.
