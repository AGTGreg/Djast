# Djast v0.2.1 security-minors Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the six parked security findings from the 2026-12-13 review in one branch, with a targeted test per fix, the full suite at the end, and the documentation last.

**Architecture:** Two framework-wide behaviours change: failures are logged by exception type and traceback frames instead of the exception text, and failure responses that used to escape as unhandled 500s become handled responses. The remaining work is test coverage and documentation. The production code stays where it is: a shared logging helper in `djast/utils/`, a database error handler in `djast/db/`, and small edits in the auth views, the SMTP backend and the OAuth callback.

**Tech Stack:** Copier template, FastAPI, SQLAlchemy 2 async, Alembic, slowapi, redis-py, taskiq 0.12.1, Granian, nginx, Docker Compose, React admin (Vite), pytest.

**Spec:** the six parked findings in `proto/IDEAS.md` (entries of 2026-12-04, 2026-12-12 and 2026-12-13) and the owner's process decision of 2026-12-13 in the session: one branch, targeted tests per fix, full suite at the end, plan first, docs last.

## Scope

In this branch:

1. The SMTP failure log must not name the recipient, and its exception text must not reach the log either.
2. Database driver error text must not reach the log, because it can quote a stored value such as an email address.
3. The OAuth callback's `error` query parameter gets a length limit.
4. `/auth/resend-verification` answers a handled response when the direct send fails, instead of an unhandled 500 that bypasses CORS.
5. The three missing tests from the stage-2 and stage-3 reviews: bulk-delete rows survive a refusal, staff privilege-flag values are covered and a refused set-password leaves the hash unchanged, and a read-only Enum column still registers in the admin.
6. The two documentation gaps: `/media/` files cannot be framed, and the CSRF module docstring names `reject_cross_site`.

Out of scope, stays parked in `proto/IDEAS.md`: the `canWrite` reset, the `NULL` boolean display, the nullable JSON default, the dev media folder and volume, the `docs/admin.md` address link, the stage-1 items other than the callback `error` cap, the SPA `index.html` cache header, and the Dokploy replacement. Tagging `v0.2.1` is the owner's decision after the merge.

## Global Constraints

- One branch, `fix/v0.2.1-security-minors`, one PR into `master`. The owner merges; this plan does not merge.
- Edit `template/` only. Generate the throwaway instance with `make dev` (writes `/tmp/djast-dev/MyProject`) and run it with `cd /tmp/djast-dev/MyProject && docker compose up -d --build`. Never edit the generated copy.
- Every Python command runs in the container: `docker compose exec app python -m pytest …`. The host has no app Python environment.
- Per task, run only that task's tests, in both auth modes:
  `docker compose exec app python -m pytest <paths>`
  `docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest <paths>`
- Run the full suite only in Task 6. Then run it on SQLite and Postgres, in both modes, per `docs/testing.md`.
- If a task's new test exposes a production bug, fix it in that task; do not defer it to Task 6.
- Public wording: commits, test names, docs and DEC entries describe behaviour only. Do not describe an exploit or an unpublished weakness.
- `sh proto/bin/check` passes before every commit that touches `proto/` or `AGENTS.md`.
- One commit per task. The final records commit names the real short hashes of the work commits.
- Docs are the last implementation task. Records and the PR follow.

## Review Focus

- An exception whose text contains a bound value or a recipient address must not put that value into any log line, from a route logger or from the unhandled database-error handler.
- A failed verification-email resend must reach the browser as a handled 503 with CORS headers, not as an unhandled 500.
- The OAuth `error` cap must accept 64 characters and refuse 65 with 422, while a normal short provider error still redirects.
- A privilege flag sent as `1`, `"true"` or `null` must not slip past the staff write guard, and a refused set-password must leave the stored hash unchanged.
- A read-only Enum column listed in `field_options` must still register and build the admin schema.
- A bulk delete refused by one model listener must leave every row in the database.

---

## Task 1: Safe exception logging and the SMTP failure log

**Files:**
- Create: `template/app/djast/utils/logging.py`
- Create: `template/app/djast/tests/test_logging.py`
- Modify: `template/app/djast/utils/email_backends/smtp.py`
- Modify: `template/app/djast/tests/test_email.py`
- Modify: `template/app/auth/utils/auth_backend.py`
- Modify: `template/app/auth/views.py`
- Modify: `template/app/auth/tests/test_log_hygiene.py`

**Interfaces:**
- Produces: `log_exception(logger: logging.Logger, message: str, exc: BaseException, *args: object) -> None` in `djast.utils.logging`. It logs at ERROR with `message % args` when args are given, the exception's type name, and `"".join(traceback.format_tb(exc.__traceback__))`. It never logs `str(exc)`, `repr(exc)` or `exc_info`.
- `smtp.py` uses it with `"Failed to send email."` and re-raises the original exception.
- `auth_backend.create_user` uses it with `"Verification email for user %s was not sent."` and the user id.
- `auth.views.forgot_password` uses it with `"Password reset email for user %s was not sent."` and the user id.

- [ ] **Step 1: Write the failing helper test**

```python
# template/app/djast/tests/test_logging.py
"""Failures are logged by type and frames, never by exception text."""
import logging

from djast.utils.logging import log_exception


def test_log_exception_keeps_the_message_type_and_frames_but_not_the_text(caplog):
    secret = "secret-" + "value"

    def _raise():
        raise RuntimeError(f"driver said {secret}")

    try:
        _raise()
    except RuntimeError as exc:
        with caplog.at_level(logging.ERROR, logger="djast.test.logging"):
            log_exception(
                logging.getLogger("djast.test.logging"),
                "Mail for user %s failed.",
                exc,
                7,
            )

    assert secret not in caplog.text
    assert "Mail for user 7 failed." in caplog.text
    assert "RuntimeError" in caplog.text
    assert "_raise" in caplog.text
```

- [ ] **Step 2: Run the helper test and confirm it fails**

Run: `docker compose exec app python -m pytest djast/tests/test_logging.py -q`
Expected: FAIL with `ModuleNotFoundError` or `ImportError` for `djast.utils.logging`.

- [ ] **Step 3: Implement `log_exception`**

```python
# template/app/djast/utils/logging.py
"""Log helpers that keep third-party text out of log lines."""
from __future__ import annotations

import logging
import traceback


def log_exception(
    logger: logging.Logger,
    message: str,
    exc: BaseException,
    *args: object,
) -> None:
    """Log a failure by message, exception type and traceback frames.

    ``str(exc)`` is deliberately absent: a database driver or an SMTP server
    can quote a stored value or a recipient address in its error text.
    """
    logger.error(
        "%s (%s)\n%s",
        message % args if args else message,
        type(exc).__name__,
        "".join(traceback.format_tb(exc.__traceback__)),
    )
```

- [ ] **Step 4: Run the helper test and confirm it passes**

Run: `docker compose exec app python -m pytest djast/tests/test_logging.py -q`
Expected: PASS.

- [ ] **Step 5: Update the SMTP failure test and the two auth mail-failure tests**

In `template/app/djast/tests/test_email.py`, extend `test_send_message_raises_on_error` with a fourth parameter, `ConnectionErrors("550 rejected user@example.com")`. After the call, replace the message assertion with:

```python
        log = "\n".join(
            r.getMessage() for r in caplog.records
            if r.name == "djast.utils.email_backends.smtp"
        )
        assert "Failed to send email." in log
        assert "user@example.com" not in caplog.text
        assert type(exc).__name__ in log
```

In `template/app/auth/tests/test_log_hygiene.py`, add a new `_error_text` helper next to `_error_record`; keep `_error_record` and the generic-error test as they are until Task 2 changes those logs:

```python
def _error_text(caplog, logger_name):
    return "\n".join(
        r.getMessage() for r in caplog.records
        if r.name == logger_name and r.levelno == logging.ERROR
    )
```

- `test_unsent_reset_email_is_logged`: make the side effect `ConnectionError(f"smtp rejected {payload['email']}")`; assert the email is not in `caplog.text`, and `"ConnectionError"` and `"File "` are in `_error_text(caplog, "auth.views")`.
- `test_unsent_signup_verification_email_is_logged`: the same side effect and assertions with logger `"auth.utils.auth_backend"`.

- [ ] **Step 6: Run the mail-failure tests and confirm they fail**

Run:
`docker compose exec app python -m pytest djast/tests/test_email.py auth/tests/test_log_hygiene.py -q`
Expected: FAIL — the SMTP log still contains the recipient, and the auth logs still contain the SMTP text.

- [ ] **Step 7: Implement the logging changes**

In `template/app/djast/utils/email_backends/smtp.py`, import `log_exception` and replace the failure block:

```python
        except Exception as exc:
            log_exception(logger, "Failed to send email.", exc)
            raise
```

In `template/app/auth/utils/auth_backend.py` (`create_user`), replace the verification-mail `logger.exception`:

```python
            except Exception as exc:
                # Email send failure must never block signup
                log_exception(
                    logger,
                    "Verification email for user %s was not sent.",
                    exc,
                    new_user.id,
                )
```

In `template/app/auth/views.py` (`forgot_password`), replace the reset-mail `logger.exception`:

```python
    except Exception as exc:
        log_exception(
            logger, "Password reset email for user %s was not sent.", exc, user.id
        )
```

Add `from djast.utils.logging import log_exception` to both files.

- [ ] **Step 8: Run the targeted tests in both modes and confirm they pass**

Run:
`docker compose exec app python -m pytest djast/tests/test_logging.py djast/tests/test_email.py auth/tests/test_log_hygiene.py -q`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest djast/tests/test_logging.py djast/tests/test_email.py auth/tests/test_log_hygiene.py -q`
Expected: PASS in both modes.

- [ ] **Step 9: Commit**

```bash
git add template/app/djast/utils/logging.py template/app/djast/tests/test_logging.py \
  template/app/djast/utils/email_backends/smtp.py template/app/djast/tests/test_email.py \
  template/app/auth/utils/auth_backend.py template/app/auth/views.py \
  template/app/auth/tests/test_log_hygiene.py
git commit -m "Log email failures by type and frames, not recipient text"
```

---

## Task 2: Keep database driver text out of logs

**Files:**
- Create: `template/app/djast/db/errors.py`
- Create: `template/app/djast/tests/test_db_errors.py`
- Modify: `template/app/main.py`
- Modify: `template/app/auth/views.py`
- Modify: `template/app/auth/tests/test_log_hygiene.py`

**Interfaces:**
- Consumes: `log_exception` from Task 1.
- Produces: `handle_database_error(request: Request, exc: DBAPIError) -> JSONResponse` in `djast.db.errors`. It logs `"Unhandled database error."` through `log_exception` and returns status 500 with `{"detail": "An internal database error occurred."}`.
- `create_app` registers it with `app.add_exception_handler(DBAPIError, handle_database_error)`.

- [ ] **Step 1: Write the failing handler test**

```python
# template/app/djast/tests/test_db_errors.py
"""A database error's driver text never reaches the log or the client."""
import logging

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import DBAPIError

from djast.db.errors import handle_database_error


async def test_unhandled_db_errors_are_logged_without_their_text(caplog):
    secret = "duplicate-" + "user@example.com"
    app = FastAPI()
    app.add_exception_handler(DBAPIError, handle_database_error)

    @app.get("/boom")
    async def boom():
        raise DBAPIError(
            "INSERT INTO auth_user ...",
            {},
            Exception(f"duplicate key value violates unique constraint: {secret}"),
        )

    with caplog.at_level(logging.ERROR, logger="djast.db.errors"):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="https://test"
        ) as client:
            resp = await client.get("/boom")

    assert resp.status_code == 500
    assert resp.json()["detail"] == "An internal database error occurred."
    assert secret not in caplog.text
    assert "DBAPIError" in caplog.text
    assert "File " in caplog.text
```

- [ ] **Step 2: Run the handler test and confirm it fails**

Run: `docker compose exec app python -m pytest djast/tests/test_db_errors.py -q`
Expected: FAIL with `ModuleNotFoundError` for `djast.db.errors`.

- [ ] **Step 3: Implement the handler and register it**

```python
# template/app/djast/db/errors.py
"""The app's response to a database error nothing else caught."""
from __future__ import annotations

import logging

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError

from djast.utils.logging import log_exception

logger = logging.getLogger(__name__)


async def handle_database_error(request: Request, exc: DBAPIError) -> JSONResponse:
    """Log the failure without its driver text and answer generically."""
    log_exception(logger, "Unhandled database error.", exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal database error occurred."},
    )
```

In `template/app/main.py`, add `from sqlalchemy.exc import DBAPIError` and `from djast.db.errors import handle_database_error`, then register the handler after the `FastAPI(...)` construction:

```python
    app.add_exception_handler(DBAPIError, handle_database_error)
```

- [ ] **Step 4: Run the handler test and confirm it passes**

Run: `docker compose exec app python -m pytest djast/tests/test_db_errors.py -q`
Expected: PASS.

- [ ] **Step 5: Write the failing route-log test**

Add to `template/app/auth/tests/test_log_hygiene.py`, reusing the existing parametrization pattern:

```python
@pytest.mark.parametrize(
    "path, target",
    [
        ("signup", "create_user"),
        ("token", "authenticate_user"),
        ("refresh", "refresh_access_token"),
    ],
    ids=["signup", "token", "refresh"],
)
async def test_auth_db_errors_are_logged_without_their_text(
    auth_client, caplog, monkeypatch, path, target,
):
    from sqlalchemy.exc import DBAPIError

    client, mode, _db = auth_client
    secret = "duplicate-" + "user@example.com"
    exc = DBAPIError(
        "INSERT ...", {},
        Exception(f"duplicate key value violates unique constraint: {secret}"),
    )
    monkeypatch.setattr(auth_backend, target, AsyncMock(side_effect=exc))
    payload, login_form = new_user_payload(mode, password=strong_password())
    url = f"{auth_prefix()}/{path}"

    with caplog.at_level(logging.ERROR):
        if path == "signup":
            resp = await client.post(url, json=payload)
        elif path == "token":
            resp = await client.post(url, data=login_form)
        else:
            resp = await client.post(url, headers={"Cookie": "refresh_token=x"})

    assert resp.status_code == 500
    assert secret not in caplog.text
    assert "DBAPIError" in caplog.text
```

- [ ] **Step 6: Run it and confirm it fails**

Run: `docker compose exec app python -m pytest auth/tests/test_log_hygiene.py -q`
Expected: FAIL — the route's `logger.exception` still includes the driver text.

- [ ] **Step 7: Replace the three generic auth logs**

In `template/app/auth/views.py`, change the generic handlers in `signup`, `login` and `refresh_token`:

```python
    except Exception as exc:
        log_exception(logger, "Unexpected error during signup.", exc)
```

Use `"Unexpected error during login."` and `"Unexpected error during token refresh."` in the other two.

- [ ] **Step 8: Update the generic auth-error test**

In `template/app/auth/tests/test_log_hygiene.py`, `test_unexpected_auth_errors_are_logged_with_a_traceback` now gets its type and frames from the message, not from `exc_info`. Replace its `_error_record` assertion with:

```python
    text = _error_text(caplog, "auth.views")
    assert "RuntimeError" in text
    assert "File " in text
```

Remove `_error_record` if no test uses it any more.

- [ ] **Step 9: Run both targeted test files in both modes and confirm they pass**

Run:
`docker compose exec app python -m pytest djast/tests/test_db_errors.py auth/tests/test_log_hygiene.py -q`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest djast/tests/test_db_errors.py auth/tests/test_log_hygiene.py -q`
Expected: PASS in both modes.

- [ ] **Step 10: Commit**

```bash
git add template/app/djast/db/errors.py template/app/djast/tests/test_db_errors.py \
  template/app/main.py template/app/auth/views.py template/app/auth/tests/test_log_hygiene.py
git commit -m "Keep database driver text out of error logs"
```

---

## Task 3: Cap the OAuth callback's `error` parameter

**Files:**
- Modify: `template/app/auth/views.py`
- Modify: `template/app/auth/tests/test_oauth.py`

**Interfaces:**
- The callback signature changes from `error: str | None = Query(None)` to `error: str | None = Query(None, max_length=64)`. The longest RFC 6749 code is `temporarily_unavailable` (23 characters); 64 leaves room for a provider's extension code.

- [ ] **Step 1: Write the failing boundary test**

```python
async def test_callback_caps_the_error_parameter(oauth_client):
    client, _ = oauth_client
    path = f"{_auth_prefix()}/oauth/google/callback"

    at_limit = await client.get(path, params={"error": "x" * 64})
    too_long = await client.get(path, params={"error": "x" * 65})

    assert at_limit.status_code == 302
    assert too_long.status_code == 422
```

- [ ] **Step 2: Run it and confirm it fails**

Run: `docker compose exec app python -m pytest auth/tests/test_oauth.py -q -k caps_the_error_parameter`
Expected: FAIL — the 65-character request is handled (302) instead of refused (422).

- [ ] **Step 3: Add the limit**

In `template/app/auth/views.py`, `oauth_callback`:

```python
    error: str | None = Query(None, max_length=64),
```

- [ ] **Step 4: Run the test in both modes and confirm it passes**

Run:
`docker compose exec app python -m pytest auth/tests/test_oauth.py -q -k caps_the_error_parameter`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest auth/tests/test_oauth.py -q -k caps_the_error_parameter`
Expected: PASS in both modes.

- [ ] **Step 5: Commit**

```bash
git add template/app/auth/views.py template/app/auth/tests/test_oauth.py
git commit -m "Cap the OAuth callback error parameter"
```

---

## Task 4: A failed verification resend answers a handled error

**Files:**
- Modify: `template/app/auth/views.py`
- Modify: `template/app/auth/tests/test_verification.py`

**Interfaces:**
- Consumes: `log_exception` from Task 1.
- `/auth/resend-verification` keeps its 429 `EmailCooldown` answer and gains a 503 answer for any other send failure: `"Could not send the verification email. Try again later."` It logs `"Verification email for user %s was not sent."` with the user id and the exception type, never the recipient address.

- [ ] **Step 1: Write the failing test**

Add to `template/app/auth/tests/test_verification.py`:

```python
@pytest.mark.asyncio
async def test_resend_verification_answers_a_handled_error_when_the_send_fails(
    auth_client, caplog, monkeypatch,
):
    import logging
    from unittest.mock import AsyncMock

    client, mode, _session = auth_client
    user_id, payload, login_form = await _signup(client, mode)
    login = await client.post(f"{_auth_prefix()}/token", data=login_form)
    assert login.status_code == 200, login.text
    token = _extract_access_token(login.json())

    secret = "smtp rejected " + payload["email"]
    monkeypatch.setattr(
        "auth.utils.auth_backend.check_email_cooldown", AsyncMock()
    )
    monkeypatch.setattr(
        "djast.utils.email.send_template_email",
        AsyncMock(side_effect=ConnectionError(secret)),
    )

    with caplog.at_level(logging.ERROR):
        resp = await client.post(
            f"{_auth_prefix()}/resend-verification",
            headers={
                "Authorization": f"Bearer {token}",
                "Origin": "http://localhost:5173",
            },
        )

    assert resp.status_code == 503
    assert resp.json()["detail"] == (
        "Could not send the verification email. Try again later."
    )
    assert resp.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert payload["email"] not in caplog.text
    assert str(user_id) in caplog.text
    assert "ConnectionError" in caplog.text
```

- [ ] **Step 2: Run it and confirm it fails**

Run: `docker compose exec app python -m pytest auth/tests/test_verification.py -q -k handled_error`
Expected: FAIL with status 500, not 503.

- [ ] **Step 3: Implement the handled failure**

In `template/app/auth/views.py`, `resend_verification`, after the `EmailCooldown` handler:

```python
    except Exception as exc:
        log_exception(
            logger,
            "Verification email for user %s was not sent.",
            exc,
            user.id,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not send the verification email. Try again later.",
        )
```

- [ ] **Step 4: Run the test in both modes and confirm it passes**

Run:
`docker compose exec app python -m pytest auth/tests/test_verification.py -q -k handled_error`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest auth/tests/test_verification.py -q -k handled_error`
Expected: PASS in both modes.

- [ ] **Step 5: Run the neighbouring verification tests**

Run:
`docker compose exec app python -m pytest auth/tests/test_verification.py -q`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest auth/tests/test_verification.py -q`
Expected: PASS — the cooldown test still gets 429 and sends once.

- [ ] **Step 6: Commit**

```bash
git add template/app/auth/views.py template/app/auth/tests/test_verification.py
git commit -m "Answer a failed verification resend with 503"
```

---

## Task 5: Close the three test gaps

**Files:**
- Modify: `template/app/admin/tests/test_bulk_delete.py`
- Modify: `template/app/admin/tests/test_staff_permissions.py`
- Modify: `template/app/admin/tests/test_registry.py`

**Interfaces:**
- Consumes: the existing `bulk_delete_records`, `_resolve_entry` guard and `AdminSite` registration.
- No production code is expected to change. If a test fails, fix the behaviour it names in the same task.

- [ ] **Step 1: Add the bulk-delete row assertion**

In `test_a_listener_refusal_stops_the_batch`, after the `pytest.raises` block:

```python
    assert DELETED == []
    assert await _count(session, _TestOrder) == 2
```

- [ ] **Step 2: Add the staff flag and hash assertions**

In `test_staff_cannot_write_another_record`, fetch the other user and remember the hash before the request, then re-fetch after the 403:

```python
    other = await _fresh(session, other_id)
    assert other is not None
    before = other.password

    kwargs = {"headers": headers} | ({"json": body} if body is not None else {})
    resp = await getattr(client, method)(f"{_admin()}/{path}", **kwargs)

    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"] == "Superuser access required."
    other = await _fresh(session, other_id)
    assert other is not None and other.is_staff is False
    assert other.password == before
```

Add a new parametrized test next to `test_staff_cannot_change_their_own_privilege_flags`:

```python
@pytest.mark.parametrize("flag,value", [
    ("is_superuser", 1),
    ("is_superuser", "true"),
    ("is_staff", None),
])
async def test_non_boolean_privilege_flag_values_are_refused(
    auth_client, flag, value,
):
    client, mode, session = auth_client
    own_id, headers = await _user(client, mode, session, staff=True)
    body = await _form_body(client, headers, own_id)
    body[flag] = value

    resp = await client.put(
        f"{_admin()}/Auth/User/{own_id}/", json=body, headers=headers
    )

    assert resp.status_code == 403, resp.text
    own = await _fresh(session, own_id)
    assert [getattr(own, f) for f in _FLAGS] == [True, False, True]
```

- [ ] **Step 3: Add the read-only Enum registration test**

In `template/app/admin/tests/test_registry.py`, after the Enum tests:

```python
class _ReadOnlyEnumItem(Model):
    __tablename__ = "test_readonly_enum_item"

    colour: Mapped[Colour] = mapped_column(
        SAEnum(Colour, native_enum=False, length=16),
        server_default=Colour.RED.value,
    )


def test_a_read_only_enum_column_still_registers(fresh_registry):
    from admin.registry import AdminSite
    from admin.schemas import SchemaResponse

    class _ReadOnlyEnumAdmin(ModelAdmin):
        app_name = "TestApp"
        field_options = {"colour": [Colour.RED]}

    site = AdminSite()
    site.register(
        _ReadOnlyEnumItem,
        admin_class=_ReadOnlyEnumAdmin,
        app_name="TestApp",
    )
    entry = site.get_model_entry("TestApp", "_ReadOnlyEnumItem")
    field = next(f for f in entry.fields if f.name == "colour")

    assert field.editable is False
    SchemaResponse.model_validate(site.get_schema())
```

- [ ] **Step 4: Run the three test files in both modes**

Run:
`docker compose exec app python -m pytest admin/tests/test_bulk_delete.py admin/tests/test_staff_permissions.py admin/tests/test_registry.py -q`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest admin/tests/test_bulk_delete.py admin/tests/test_staff_permissions.py admin/tests/test_registry.py -q`
Expected: PASS in both modes. If the bulk-delete row count is not 2, the batch is deleting rows before the refusal; wrap the delete loop in `session.begin_nested()` so the refusal rolls the batch back, and adjust the `DELETED` assertion to what the savepoint does.

- [ ] **Step 5: Commit**

```bash
git add template/app/admin/tests/test_bulk_delete.py \
  template/app/admin/tests/test_staff_permissions.py \
  template/app/admin/tests/test_registry.py
git commit -m "Cover the refused writes and the read-only Enum registration"
```

---

## Task 6: Full suite, both modes, SQLite and Postgres

**Files:** none expected; fixes may touch any file named above.

- [ ] **Step 1: Run the full SQLite suite in both modes**

```bash
cd /tmp/djast-dev/MyProject
docker compose exec app python -m pytest
docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest
```

Expected: all tests pass in both modes.

- [ ] **Step 2: Create the Postgres test database once**

```bash
docker compose exec db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "CREATE DATABASE test_db OWNER $POSTGRES_USER;"'
```

If it already exists, skip the error and continue.

- [ ] **Step 3: Run the full Postgres suite in both modes**

```bash
docker compose exec app sh -c 'TEST_DATABASE_URL="postgresql+asyncpg://$DB_USER:$DB_PASSWORD@db:5432/test_db" python -m pytest'
docker compose exec -e AUTH_USER_MODEL_TYPE=email app sh -c 'TEST_DATABASE_URL="postgresql+asyncpg://$DB_USER:$DB_PASSWORD@db:5432/test_db" python -m pytest'
```

Expected: all tests pass in both modes.

- [ ] **Step 4: Fix any failure in the task that owns it**

Return to that task's files, add the failing regression test, make it pass, and rerun that task's targeted tests before rerunning the full suite. Commit the fix as its own commit (`Fix full-suite failure in …`) so the worklog can name it.

- [ ] **Step 5: Commit only if Step 4 changed files**

```bash
git add <the files the fix touched>
git commit -m "Fix full-suite failure in <area>"
```

---

## Task 7: Documentation last

**Files:**
- Modify: `docs/production-deployment.md`
- Modify: `docs/security.md`
- Modify: `docs/auth.md`
- Modify: `docs/email.md`
- Modify: `docs/conventions.md`
- Modify: `template/app/djast/utils/csrf.py` (module docstring only)

- [ ] **Step 1: Update the media and Redis lines**

In `docs/production-deployment.md`, "Static and media files":

- In the `/media/` bullet, add: "Files there cannot be framed." after the sandbox sentence.
- Shorten the Redis sentence to: "Redis runs with append-only persistence, a 256 MB memory cap (`--maxmemory 256mb`) and the `noeviction` policy; data is persisted in the `redis_data` volume."

- [ ] **Step 2: Document the logging rule**

In `docs/security.md`, under "Database Security", add:

```markdown
- Unhandled database errors are logged by exception type and traceback frames only; the driver's message is never written to the log, because it can quote stored values such as an email address. Failed email sends follow the same rule, so a recipient address stays out of the log; the caller logs the user id instead.
```

In `docs/conventions.md`, "Security", add:

```markdown
- Log database and email failures by exception type and traceback frames, never by the exception text; a driver or SMTP message can quote a stored value or a recipient address.
```

- [ ] **Step 3: Document the auth behaviour**

In `docs/auth.md`:

- Endpoint table: change the `/resend-verification` row to "Resend verification email (5-min cooldown; answers 503 when the send fails)".
- "Callback errors": add "The callback refuses an `error` parameter longer than 64 characters with 422; the provider's own error text never reaches the URL."
- The signup/resend prose: add one sentence that a failed resend answers 503 `Could not send the verification email. Try again later.` and a frontend may retry after the cooldown.

In `docs/email.md`, under "Sending emails", add:

```markdown
A failed send raises. The backend logs the exception type and traceback frames, not the recipient address; the auth callers log the user id. A delivery failure therefore never puts an email address in the log.
```

- [ ] **Step 4: Name `reject_cross_site` in the CSRF module docstring**

In `template/app/djast/utils/csrf.py`, add to the module docstring, after the `csrf_protect` paragraph:

```markdown
The module also provides ``reject_cross_site``: a FastAPI dependency that
refuses a browser request marked ``Sec-Fetch-Site: cross-site`` unless its
origin is listed in ``CORS_ALLOW_ORIGINS``. The login endpoints use it; see
``docs/security.md``, "Cross-site login requests".
```

- [ ] **Step 5: Check the rendered template compiles**

Run:
`docker compose exec app python -m compileall -q djast/utils/csrf.py`
Expected: no output, exit 0.

- [ ] **Step 6: Commit**

```bash
git add docs/production-deployment.md docs/security.md docs/auth.md docs/email.md \
  docs/conventions.md template/app/djast/utils/csrf.py
git commit -m "Document the log rule, the resend 503 and the CSRF helper"
```

---

## Task 8: Records, PR and merge hand-off

**Files:**
- Modify: `proto/STATE.md`
- Modify: `proto/IDEAS.md`
- Modify: `proto/decisions.md`
- Modify: `proto/WORKLOG.md`

- [ ] **Step 1: Add the two DEC entries**

At the top of `proto/decisions.md`, after the `---`:

```markdown
## DEC-048 — Failures are logged by type and frames, never by exception text (2026-12-13)
**Status:** standing
**Decision:** `djast.utils.logging.log_exception` logs an error message, the exception's type name and its traceback frames. Database and email failure logs use it, and an unhandled `DBAPIError` answers a generic 500 through `djast.db.errors.handle_database_error`. The exception's own text never enters a log line.
**Why:** A database driver can quote a bound value (an email address in a duplicate-key message) and an SMTP server can quote the recipient. Hiding SQLAlchemy's parameter list is not enough, because the driver's message is separate. What would change our mind: a logging filter that reliably redacts a driver-specific message without losing the useful frames.
**Alternatives considered:** `hide_parameters=True` in every mode (already done for SQLAlchemy's own list; the driver text remains); logging filters that match value shapes (fragile, driver-specific).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._

## DEC-049 — A failed verification resend answers 503 (2026-12-13)
**Status:** standing
**Decision:** `/auth/resend-verification` keeps its 429 answer for the email cooldown. Any other send failure is logged with the user id and the exception type, then answered with 503 and `Could not send the verification email. Try again later.`
**Why:** An unhandled 500 is produced outside `CORSMiddleware`, so the browser sees a network error and cannot read the message. A 503 is a handled service failure that carries the CORS headers.
**Alternatives considered:** A handled 500 (less precise); a 202 answer that pretends the mail was queued (false when the direct backend raised).
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._
```

- [ ] **Step 2: Update `proto/IDEAS.md`**

Delete the SMTP entry and the database driver error entry. Trim the completed clauses from the three review entries:

- Stage 1: remove "the callback's `error` parameter has no `max_length`;".
- Stage 2: remove the `/auth/resend-verification` clause, the read-only Enum test clause, and the bulk-delete row-survival clause. Keep the nullable JSON and `NULL` boolean items.
- Stage 3: remove the admin staff-test clause, the `/media/` framing and Redis wording clause, and the `csrf.py` docstring clause. Keep `canWrite`, `docs/building_an_spa.md`, and `docs/admin.md`.

- [ ] **Step 3: Update `proto/STATE.md`**

Set the Milestone to the six findings, checked off, with the full-suite line. Set:

- **Roadmap position:** "v0.2.x: polish after the round-3 fixes."
- **Next:** "Owner: review and merge the PR for `fix/v0.2.1-security-minors`; after the merge decide whether to tag `v0.2.1` (PATCH)."
- **Standing:** add the branch and the six fixes, the DEC numbers, and the test counts from Task 6.
- **Waiting on:** the owner's review and merge.
- **As of:** the date of the records commit.

- [ ] **Step 4: Write the worklog entry**

Use the real short hashes from `git log --oneline master..HEAD`; the entry names every work commit. Format per `AGENTS.md`, at most 12 lines, tags `auth`, `admin`, `docs`, `workspace`. Open state: "PR open, not merged; `v0.2.1` not tagged."

- [ ] **Step 5: Check the record and commit**

Run: `sh proto/bin/check`
Expected: `proto check: OK`.

```bash
git add proto/STATE.md proto/IDEAS.md proto/decisions.md proto/WORKLOG.md
git commit -m "Record the v0.2.1 security-minors branch"
```

- [ ] **Step 6: Push and open the PR**

```bash
git push -u origin fix/v0.2.1-security-minors
gh pr create --base master --head fix/v0.2.1-security-minors \
  --title "v0.2.1: six parked security minors" \
  --body "Fixes the six parked findings: SMTP and database error logs keep values out; the OAuth callback caps its error parameter; a failed verification resend answers 503 with CORS; the three review test gaps are covered; and the media and CSRF documentation is updated. Tests: full suite in both auth modes on SQLite and Postgres. Existing projects: no action required; the logging changes are portable by copying `djast/utils/logging.py` and the auth log lines."
```

Check `gh auth status` before the `gh` command. Do not merge; report the PR URL to the owner.

---

## Self-Review

- **Scope coverage:** each of the six findings has a task: 1 (SMTP), 2 (DB text), 3 (OAuth cap), 4 (resend 503), 5 (three tests), 6/7 (docs). The two docs items are in Task 7.
- **Type consistency:** `log_exception` is defined in Task 1 and consumed by Tasks 2 and 4; `handle_database_error` is defined and registered in Task 2. The test names and logger names match the existing modules.
- **Review Focus:** each risk line has a test in its owning task (helpers, SMTP, auth logs, handler, OAuth boundary, resend CORS, staff flags/hash, read-only Enum, bulk rows).
- **Proportion:** the plan names interfaces, test names and exact assertions; the implementation bodies are left to the executor.
