# Ideas — Djast

Protocol: `AGENTS.md` → "IDEAS.md protocol" (capture format, promote/reject lifecycle, milestone-completion sweep).

---

## Fix the OAuth username example in `docs/auth.md` (2026-12-07)
It says django-mode OAuth usernames get a numeric suffix if taken (`alice1`); `_generate_username` in `auth/utils/oauth.py` always appends `_` plus 8 hex characters. Seen while editing the linking docs (worklog 2026-12-07).

## A "connect a provider" flow for logged-in users (approach B) (2026-12-07)
A logged-in user links Google or GitHub from their settings, so linking no longer depends on matching emails. Parked as the larger alternative to DEC-013: a new endpoint plus frontend work in every project.

## Two real refreshes racing with the same token: the second gets 401 (2026-12-07)
Reported by the review of the refresh-reuse fix, from a probe on SQLAlchemy 2.1.9 (not re-run): after the consume UPDATE in `refresh_access_token` matches 0 rows, the re-read returns the request's own cached object (no `populate_existing`), so the replacement lookup fails. `test_refresh_concurrent_requests_return_same_replacement` shares one session and cannot see it. Pre-existing. Fix: `populate_existing=True` on that re-read plus a real-session concurrency test on Postgres (worklog 2026-12-07 11:40, DEC-012).

## Ship a Copier answers file so generated projects can run `copier update` (2026-12-01)
The template has no `{{ _copier_conf.answers_file }}.jinja`, so new projects get no `.copier-answers.yml` and cannot pull framework fixes with `copier update`, tags or not. Found while setting up release tags (worklog 2026-12-01, DEC-001). When it lands, `_tasks` also run on update: check that an update does not regenerate `dev.env` secrets (the script already refuses to copy a filled `dev.env` into `dev.env.example`, worklog 2026-12-03 A3).

## Every generated project ships an empty `.git/` folder (2026-12-01)
`copier.yml` excludes `.git/` with a trailing slash, which drops the folder's contents but not the folder — the same bug DEC-002 hit with `/proto/`. Seen in the v0.1.0 output too, so it is shipped. Fix on its own branch: `.git/` → `.git`, then regenerate and check (worklog 2026-12-01).

## Bump react-router in the admin frontend (2026-12-03)
`npm audit --omit=dev` reports two high-severity advisories against the locked `react-router` (range 6.0.0–7.18.4), present before and after P3. Own branch: bump, rebuild, browser-check the admin (worklog 2026-12-03 19:51).

## Two misleading admin answers (2026-12-03)
Set-password with a record id that cannot be cast answers 200 "Password changed successfully." and changes nothing (`admin/utils/crud.py` `admin_set_password` returns early; should raise `LookupError` → 404). A create or update rejected by a missing foreign-key target answers 409 "A record with the given values already exists.". Both pre-existing; found by the C4 review (worklog 2026-12-03).

## Admin forms ignore callable column defaults (2026-12-03)
`get_schema` keeps only scalar defaults (str, int, float, bool), so a NOT NULL column with `default=dict` or another callable is required in the admin form and the model default never applies from there. Affects every field type, JSON included. Found by the C3 review, which suggested leaving an untouched empty JSON field out on create (worklog 2026-12-03).

## Keep bound values out of database driver error text too (2026-12-04)
`hide_parameters` removes only SQLAlchemy's own listing of the values; a driver's message can still quote one. A stronger guarantee would need an error handler that scrubs the driver message before it is logged. Found by the B1 review (worklog 2026-12-04 11:15).

## Validate the project name in copier.yml (2026-12-04)
Copier accepts any project name. "Tom's Blog" fails at generation (the secrets task's shell command breaks on the quote) and "---" renders no files at all (empty folder name). A validator allowing letters, digits, spaces, hyphens and underscores would stop both. Found by the D1 review; the Dokploy alias already uses a sanitised `project_host` (worklog 2026-12-04).
