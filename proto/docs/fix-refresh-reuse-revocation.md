# Refresh-token reuse: make the revocation stick — implementation plan

**Date:** 2026-12-07 · **Status:** implemented on branch `fix/refresh-reuse-revocation` (DEC-012), not pushed. This repo is public and this file describes the weakness: it is published only with its fix, on the owner's go (AGENTS.md → Hard rules).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When a refresh token is replayed after the grace window, every refresh token of that user stays revoked after the 401 response.

**Architecture:** `refresh_access_token` revokes the user's refresh tokens in the request session and then raises `InvalidToken`; the request session rolls back on any exception (DEC-010), so the revocation is undone. The fix: on reuse, write the revocation, commit the session, then blacklist access tokens in Redis, then raise. The commit lives in `auth_backend`, so the guarantee does not depend on how a caller handles the exception.

**Tech Stack:** FastAPI 0.14x, SQLAlchemy 2 async (aiosqlite, asyncpg), Redis, pytest-asyncio.

**Spec:** the audit finding of 2026-12-07 (owner chat), checked against:
- RFC 9700 §4.14.2 (OAuth 2.0 Security BCP): with refresh-token rotation, when an invalidated token is presented, the server "cannot determine which party submitted the invalid refresh token, but it will revoke the active refresh token."
- Djast's own promise: `docs/auth.md` → "Replay detection" and `docs/security.md` → "Replay detection": outside the grace period, all sessions for the user are revoked.

**Evidence the defect is real (measured):**
- Live app (`/tmp/djast-dev`, Postgres): login → refresh (R1 → R2) → wait 7 s → replay R1 = 401 → refresh with R2 = **200**; no `auth_refresh_token` row revoked.
- Prototype of Task 1's first test, on current `master`: fails with `(200, 3) != (401, 0)` on SQLite in both auth modes and on Postgres (django mode).
- Why the suite never caught it: every client fixture overrides `get_async_session` with one shared session that is never rolled back (`app/conftest.py` → `auth_client`).
- Present since `v0.1.0` (inferred, not run): `v0.1.0`'s `get_async_session` also rolled back on any exception thrown into it.

## Decision to record (DEC-012, proposed)

**Commit the request session in `auth_backend` before raising on refresh-token reuse.** A narrow exception to "endpoints never commit" (DEC-010): a security revocation must outlive the error response.

Alternatives rejected:
- **Write the revocation through a second session** (`async_session_factory()`). The request session may already hold write locks: `cleanup_expired_refresh_tokens` runs a `DELETE` earlier in the same request. A second connection updating the same user's rows would wait for the first, while the request waits for the second. SQLite would raise "database is locked" after its busy timeout; Postgres would wait with no deadlock detection. Inferred from the lock rules, not measured.
- **Return the 401 response instead of raising, so the endpoint "returns" and commits.** The revocation would then depend on every caller of `refresh_access_token` catching the exception and returning. The current view re-raises, which is exactly how this broke.

## Global Constraints

- Edit the template under `{{ project_pascal }}/`; generate the throwaway instance with `make dev` (writes `/tmp/djast-dev`).
- Python runs in the instance's `app` container: `docker compose exec app python -m pytest …` (working directory `/app`, so test paths start at `auth/tests/…`).
- Branch `fix/refresh-reuse-revocation` from `master`; one PR to `master`, merged with a merge commit.
- **Do not push or open the PR until the owner agrees to publish it.** The PR names the weakness.
- The 5-second grace behaviour and the concurrent-request path stay exactly as they are.
- The other callers of `logout_user_all_devices` (logout-all, change/reset password, deactivate, admin set-password) keep their current behaviour.
- Worklog `Commits:` lines carry real short hashes: commit the work, then the log.

## Review Focus

1. **Redis is down at the moment of the replay.** The database revocation must still be saved; the response may be a 500. → Task 1, Step 3.
2. **The user has other devices.** Their refresh tokens are revoked too: RFC 9700 asks for at least the active token, and Djast promises all sessions. → Task 1, Step 2 (second login).
3. **Other users are untouched.** One user's replay revokes nothing of anyone else's. → Task 1, Step 2 (second user).
4. **Replay inside the grace window** still returns the same replacement and revokes nothing. → existing test, renamed in Task 1, Step 1.
5. **Two refreshes racing with the same token** still both get the same replacement. → existing `test_refresh_concurrent_requests_return_same_replacement`, unchanged, must stay green.

---

### Task 1: Persist the revocation on reuse

**Files:**
- Modify: `{{ project_pascal }}/app/auth/utils/auth_backend.py` (`logout_user_all_devices` at about line 665; the reuse branch of `refresh_access_token` at about lines 745-759)
- Test: `{{ project_pascal }}/app/auth/tests/test_views.py`

**Interfaces:**
- Produces: `async def _revoke_user_refresh_tokens(session: AsyncSession, user_id: int) -> None` in `auth_backend.py`. It holds the bulk `UPDATE … SET revoked_at` and the `flush()` that `logout_user_all_devices` runs today, which now calls it.
- Unchanged signatures: `refresh_access_token(session, refresh_token) -> tuple[str, str]`, `logout_user_all_devices(session, user_id) -> None`.

- [ ] **Step 1: Add the real-session fixture, and rename the misnamed test**

In `auth/tests/test_views.py`, add a fixture that uses the real `get_async_session`, with no override, bound to the test engine. Rename `test_refresh_old_refresh_token_reuse_revokes_all_tokens` to `test_refresh_reuse_within_grace_returns_the_replacement`; its body already tests that, and the old name claims the opposite.

```python
@pytest_asyncio.fixture
async def real_session_client(db_engine, schema, auth_mode, monkeypatch):
    """The real get_async_session (commit on return, rollback on raise), bound
    to the test engine. Every other client fixture overrides it with one
    session that never rolls back, so only this one can see a rollback."""
    from djast import database
    from djast.rate_limit import limiter
    limiter.enabled = False
    factory = async_sessionmaker(db_engine, expire_on_commit=False)
    monkeypatch.setattr(database, "async_session_factory", factory)
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="https://test") as c:
        yield c, auth_mode, factory
```

No session stays open between requests, so nothing blocks the `schema` fixture's `DROP` (lesson: `viking://resources/djast/sqlalchemy-test-fixtures-and-model-isolation.md`).

- [ ] **Step 2: Write the failing test `test_refresh_reuse_after_grace_revokes_every_refresh_token`**

Set `settings.REFRESH_TOKEN_REUSE_GRACE_SECONDS` to `0` with `monkeypatch`, so no sleep is needed. Sign up user A, and log user A in twice (device 1 and device 2). Sign up and log in user B. Rotate device 1 once (R1 → R2), then replay R1 with `headers={"Cookie": f"refresh_token={R1}"}`. Assertions:

```python
assert replay.status_code == 401
assert refresh_with_r2.status_code == 401          # active token revoked (RFC 9700)
assert live_tokens(user_a_id) == 0                 # device 2 revoked too (Djast's promise)
assert live_tokens(user_b_id) == 1                 # nobody else touched
```

`live_tokens(user_id)` counts `RefreshToken` rows with `revoked_at IS NULL` for that user, read through a fresh `factory()` session. User ids come from the signup response (`user_id`). Send every refresh with an explicit `Cookie` header and read each new token from `resp.cookies`: the client's cookie jar only keeps the last login's cookie.

- [ ] **Step 3: Write the failing test `test_refresh_reuse_revocation_survives_a_redis_failure`**

Same setup as Step 2 for user A, device 1 only. Before the replay, `monkeypatch` `auth.utils.auth_backend.token_blacklist.add_all_for_user` with an async function that raises `ConnectionError`. Assertions:

```python
assert replay.status_code == 500
assert refresh_with_r2.status_code == 401
assert live_tokens(user_a_id) == 0
```

- [ ] **Step 4: Run both tests and watch them fail**

Run: `docker compose exec app python -m pytest auth/tests/test_views.py -k "reuse_after_grace or survives_a_redis" -q`
Expected: 2 failed. Step 2's test gets 200 for R2 and live tokens > 0; Step 3's has live tokens > 0.

- [ ] **Step 5: Implement**

Extract `_revoke_user_refresh_tokens` from `logout_user_all_devices` (same statement, same `flush()`), and have `logout_user_all_devices` call it. In `refresh_access_token`, replace the reuse branch's `await logout_user_all_devices(...)` with this order. The order is the fix:

```python
await _revoke_user_refresh_tokens(session, user.id)
# The request session rolls back when the endpoint raises (DEC-010); the
# revocation must outlive this request's 401, so it is committed first (DEC-012).
await session.commit()
await token_blacklist.add_all_for_user(user_id=user.id)   # Redis; after the commit
raise auth_exceptions.InvalidToken("Invalid refresh token.")
```

Add one line to `refresh_access_token`'s docstring: on reuse after the grace window, it commits `session` before raising.

- [ ] **Step 6: Run the refresh tests and the whole auth suite, both modes**

Run: `docker compose exec app python -m pytest auth/tests -q` and `docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest auth/tests -q`
Expected: all pass, including `test_refresh_reuse_within_grace_returns_the_replacement` and `test_refresh_concurrent_requests_return_same_replacement`.

- [ ] **Step 7: Commit**

```bash
git add "{{ project_pascal }}/app/auth/utils/auth_backend.py" "{{ project_pascal }}/app/auth/tests/test_views.py"
git commit -m "Refresh-token reuse: commit the revocation before the 401"
```

### Task 2: Record, verify end to end, prepare the PR

**Files:**
- Modify: `proto/decisions.md` (DEC-012), `proto/WORKLOG.md`, `proto/STATE.md`, this file (status → `done` once merged)
- Docs: none to change. Re-read the replay sections of `{{ project_pascal }}/docs/auth.md` and `{{ project_pascal }}/docs/security.md` and confirm they now match the code.

- [ ] **Step 1: Write DEC-012** in `proto/decisions.md`, from "Decision to record" above: what, why (RFC 9700 §4.14.2, the rollback), the two rejected alternatives, owner.

- [ ] **Step 2: Full suite, SQLite and Postgres, both auth modes**

Run the four documented commands (`{{ project_pascal }}/docs/testing.md`). Expected: same pass/skip counts as `master` plus the 2 new tests.

- [ ] **Step 3: Real-path check on a fresh instance**

`make dev`, `docker compose up --build`, `python manage.py makemigrations && python manage.py migrate` in the `app` container. Then over HTTP: sign up, log in, refresh (R1 → R2), wait 7 s, replay R1 (expect 401), refresh with R2 (expect **401**, was 200). In Postgres, every `auth_refresh_token` row of that user must have `revoked_at` set.

- [ ] **Step 4: Whole-branch review**, then fix forward on any finding that is upheld.

- [ ] **Step 5: Log it.** Worklog entry (tags `auth`; name DEC-012; Open state: "not pushed, waiting on the owner's go to publish"). Update STATE. Add the trap to `viking://resources/djast/djast-framework-traps.md`: "A write followed by a raise inside a request is rolled back; a security write that must outlive an error response commits first (DEC-012)."

- [ ] **Step 6: Stop for the owner.** Push and open the PR only on their go. PR body:
  - The fix lands before `v0.2.0` is tagged, so it ships in `v0.2.0`.
  - Projects generated from `v0.1.0` cannot `copier update`. They must port the change to `auth_backend.py` by hand.
