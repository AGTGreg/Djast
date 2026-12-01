# Ideas — Djast

Protocol: `AGENTS.md` → "IDEAS.md protocol" (capture format, promote/reject lifecycle, milestone-completion sweep).

---

## Ship a Copier answers file so generated projects can run `copier update` (2026-12-01)
The template has no `{{ _copier_conf.answers_file }}.jinja`, so new projects get no `.copier-answers.yml` and cannot pull framework fixes with `copier update`, tags or not. Found while setting up release tags (worklog 2026-12-01, DEC-001).

## Every generated project ships an empty `.git/` folder (2026-12-01)
`copier.yml` excludes `.git/` with a trailing slash, which drops the folder's contents but not the folder — the same bug DEC-002 hit with `/proto/`. Seen in the v0.1.0 output too, so it is shipped. Fix on its own branch: `.git/` → `.git`, then regenerate and check (worklog 2026-12-01).
