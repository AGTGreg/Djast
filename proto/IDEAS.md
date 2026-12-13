# Ideas — Djast

Protocol: `AGENTS.md` → "IDEAS.md protocol" (capture format, promote/reject lifecycle, milestone-completion sweep).

---

## Small fixes from the stage-3 review (2026-12-13)
Admin staff tests: send the flags as `1`, `"true"` and `null`, and assert a refused set-password leaves the hash unchanged; the admin frontend: reset `canWrite` to false when a schema fetch starts or fails; `djast/utils/csrf.py`: the module docstring names `reject_cross_site`; `docs/production-deployment.md`: say `/media/` files cannot be framed, and shorten the Redis `noeviction` line; `docs/building_an_spa.md`: mount the dev media folder with `check_dir=False` and give dev a media volume; `docs/admin.md`: point to `auth.md` on editing a user's address. From the whole-branch review of stage 3; minors, not fixed.

## Small fixes from the stage-2 review (2026-12-13)
`/auth/resend-verification`: catch a direct-send email failure and answer a handled error (the unhandled 500 carries no CORS headers); a test that a read-only Enum column still registers in the admin; the bulk-delete refusal test should assert the rows survive; `docs/admin.md` and DEC-030: a nullable JSON column with `default=dict` left empty stores JSON `null`; the admin list shows a `NULL` boolean as "No" (the detail screen shows "—"). From the stage-2 review of 2026-12-13; the owner parked them.

## SMTP failure log: name the user, not the recipient address (2026-12-13)
`smtp.py` logs the recipient address when a send fails, while the auth views log user ids only (Task 2.19). Task 2.15 kept the line and tests it. Raised by the stage-2 review; the owner parked it on 2026-12-13.

## Serve SPA index.html with `Cache-Control: no-cache` (2026-12-12)
`SPAStaticFiles` and the shipped nginx send no cache header for `index.html`, so a browser can keep an old copy after a redeploy and ask for hashed chunks that no longer exist (the admin page stays blank). Seen during the Task 2.5 browser check; not in the round-3 plan.

## Small fixes from the stage-1 review, for stage 2 (2026-12-12)
`auth.md`: `invalid_state` in a link flow lands on the login URL; `models.md`: the SQLite naive-time note covers ORM-set values only; the callback's `error` parameter has no `max_length`; `ipv6=off` on the nginx resolver; callback tests for `account_inactive` and `oauth_failed`; the URL-override test's first assertion uses its own client. From the review of 2026-12-12 02:35; the `alembic check` question was settled by DEC-029. The `.dockerignore` comment and the README/quickstart note order were folded into stage-2 Tasks 2.31 and 2.29.

## Keep bound values out of database driver error text too (2026-12-04)
`hide_parameters` removes only SQLAlchemy's own listing of the values; a driver's message can still quote one. A stronger guarantee would need an error handler that scrubs the driver message before it is logged. Found by the B1 review (worklog 2026-12-04 11:15).

## Replace the Dokploy deploy with the owner's own deploy scripts (2026-12-12)
The owner may replace Dokploy with deploy scripts already used on their other projects. Parked because it is future work; DEC-023 dropped the real Dokploy deploy check for `v0.2.0` meanwhile.
