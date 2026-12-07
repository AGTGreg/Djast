# Djast documentation

How to build an application with Djast. Paths such as `app/djast/settings.py`
are relative to the root of a project generated from Djast.

A generated project does not carry these pages. Its `README.md` links here, to
the pages as they were at the commit the project was generated from, so they
match its code.

| Page | Covers |
|------|--------|
| [Quickstart](quickstart.md) | Generate a project, then an end-to-end walkthrough: app, models, migrations, views, tests |
| [Conventions](conventions.md) | Project layout, coding rules, development workflow |
| [Models](models.md) | ORM base classes, Manager API, migrations, database config, Enum columns |
| [Auth](auth.md) | User models, JWT flow, OAuth, verification, password reset |
| [Admin Panel](admin.md) | Registering models, `ModelAdmin` options, field types, admin API |
| [Testing](testing.md) | Fixtures, auth-mode-per-process, running against PostgreSQL |
| [Task Queue](taskiq.md) | Defining tasks, worker discovery, cron, retries |
| [Email](email.md) | Backends, templates, Taskiq dispatch |
| [Security](security.md) | Rate limiting, CSRF, lockout, production checklist |
| [Building an SPA](building_an_spa.md) | `setup_app()` hook, SPA mounts, NGINX |
| [Production Deployment](production-deployment.md) | Prod compose, secrets, migrations, health checks |
