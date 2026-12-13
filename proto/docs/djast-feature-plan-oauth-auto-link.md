# OAuth verified-email auto-linking Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a social login join an existing Djast account when both the account's address and the provider's address are verified and the provider is authoritative for it; keep manual linking as the fallback.

**Architecture:** One setting, one branch in `get_or_create_oauth_user`, and a set of tests that pin every refusal condition. The setting defaults to on; with `EMAIL_VERIFICATION="none"` no local address is verified, so the feature stays dormant there. The existing manual link flow is unchanged.

**Tech Stack:** Copier template, FastAPI, SQLAlchemy 2 async, Alembic, redis-py, taskiq, pytest.

**Spec:** the owner's approved design of 2026-12-13 in the session; `proto/decisions.md` DEC-013 (the earlier safe auto-link conditions), DEC-017 (the current manual-only rule this feature amends), DEC-018, DEC-020, DEC-044; `docs/auth.md` and `docs/security.md`.

## Scope

In this branch:

1. Add `OAUTH_AUTO_LINK_VERIFIED_EMAIL: bool = True` in `djast/settings.py.jinja`.
2. In `get_or_create_oauth_user`, when an account already holds the provider's address, link automatically only when all of these hold:
   - the setting is on;
   - the provider says the address is verified (`email_verified`);
   - the provider is authoritative for the address (`email_authoritative`);
   - the exact normalized address has an `EmailAddress` row with `verified=True`;
   - the account is active;
   - the account has no other identity on the same provider.
3. Every other case keeps the current `account_exists` refusal, so the user logs in and uses the manual link flow.
4. An inactive account answers `account_inactive`; a second identity on the same provider answers `provider_already_linked`.
5. Docs, setting reference and production checklist.
6. Tests for each condition, the manual flow, and `ALLOW_SIGNUP=false`.

Out of scope: a notification email for the auto-link (parked), a database unique constraint on `(user_id, provider)` (a schema change), and the database driver error log already parked in `IDEAS.md`.

## Global Constraints

- One branch, `feat/oauth-auto-link-verified-email`, one PR into `master`. The owner merges.
- Edit `template/` only; test against the generated instance with copied files, then regenerate once before the final full suite.
- Targeted tests per task, in both auth modes. The fresh review runs before the full suite; the full suite runs once after the review fixes.
- The default is on. A project turns auto-linking off with `OAUTH_AUTO_LINK_VERIFIED_EMAIL=false`.
- Auto-linking always requires a verified local address, even when `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false`; that setting only affects the manual link flow.
- `ALLOW_SIGNUP=false` does not block auto-linking an existing account: it is a sign-in, not a signup.
- The release is a MINOR feature (before 1.0, `v0.3.0`); do not tag here.
- `sh proto/bin/check` passes before commits that touch `proto/`.
- Public wording: no client names, no unpublished weakness detail.

## Review Focus

- A verified local address plus an authoritative, verified provider address links the existing account and signs it in.
- An unverified local address, or a matching `User.email` with no `EmailAddress` row, never auto-links.
- An inactive account answers `account_inactive` and stays unlinked.
- A second identity on the same provider answers `provider_already_linked` and creates no duplicate.
- `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false` does not weaken auto-linking.
- The manual link flow still works, and no path creates a second account.

---

## Task 1: The setting and the safe auto-link branch

**Files:**
- Modify: `template/app/djast/settings.py.jinja`
- Modify: `template/app/auth/utils/oauth.py`
- Modify: `template/app/auth/tests/test_oauth.py`

**Interfaces:**
- Produces: `Settings.OAUTH_AUTO_LINK_VERIFIED_EMAIL: bool`, default `True`.
- `get_or_create_oauth_user` returns the existing `User` after creating the `OAuthAccount` row when the safe conditions hold; otherwise it keeps raising `OAuthError("...", code="account_exists")`.

- [ ] **Step 1: Replace the two old no-auto-link tests**

In `template/app/auth/tests/test_oauth.py`, replace `test_oauth_never_links_an_existing_account_automatically` with:

```python
@pytest.mark.asyncio
@pytest.mark.parametrize("local,provider_email,hd", [
    ("Jane@Gmail.com", "jane@gmail.com", None),
    ("jane@corp.example", "JANE@corp.example", "corp.example"),
])
async def test_oauth_auto_links_a_verified_account(
    oauth_client, db_session, local, provider_email, hd,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, local)
    await _verify_email(db_session, user_id)

    profile = {"sub": "g-jane", "email": provider_email,
               "email_verified": True, "name": "Jane"}
    if hd:
        profile["hd"] = hd

    token = await _do_oauth_flow(client, "google", profile=profile)

    assert await _me_id(client, token) == user_id
    account = await OAuthAccount.objects(db_session).get(user_id=user_id)
    assert account is not None and account.provider == "google"
    assert await User.objects(db_session).count() == 1
```

Replace `test_github_never_links_an_existing_account_automatically` with:

```python
@pytest.mark.asyncio
async def test_github_auto_links_a_verified_account(oauth_client, db_session):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "github_user@example.com")
    await _verify_email(db_session, user_id)

    token = await _do_oauth_flow(client, "github")

    assert await _me_id(client, token) == user_id
    account = await OAuthAccount.objects(db_session).get(user_id=user_id)
    assert account is not None and account.provider == "github"
    assert await User.objects(db_session).count() == 1
```

Add the opt-out test:

```python
@pytest.mark.asyncio
async def test_oauth_auto_link_can_be_turned_off(
    oauth_client, db_session, monkeypatch,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    monkeypatch.setattr(settings, "OAUTH_AUTO_LINK_VERIFIED_EMAIL", False)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    _assert_refused(resp, "account_exists")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None
```

- [ ] **Step 2: Run them and confirm the auto-link tests fail**

Run:
`docker compose exec app python -m pytest auth/tests/test_oauth.py -q -k auto_link`
Expected: the two happy-path tests FAIL because the callback still answers `account_exists`; the opt-out test passes.

- [ ] **Step 3: Add the setting**

In `template/app/djast/settings.py.jinja`, next to `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL`:

```python
    # Join an existing account on social login only when the provider vouches
    # for the address and the account's address is verified. False requires the
    # logged-in link flow.
    OAUTH_AUTO_LINK_VERIFIED_EMAIL: bool = True
```

- [ ] **Step 4: Implement the auto-link branch**

In `template/app/auth/utils/oauth.py`, replace the step-2 block in `get_or_create_oauth_user`:

```python
    email_row = await EmailAddress.objects(session).get(email=email)
    user_by_email = await User.objects(session).get(email=email)
    if email_row or user_by_email:
        if (
            settings.OAUTH_AUTO_LINK_VERIFIED_EMAIL
            and email_authoritative
            and email_row is not None
            and email_row.verified
        ):
            existing = await User.objects(session).get(
                id=email_row.user_id, is_active=True
            )
            if existing is None:
                raise auth_exceptions.OAuthError(
                    "Account is deactivated.", code="account_inactive"
                )
            if await OAuthAccount.objects(session).get(
                provider=provider, user_id=existing.id
            ):
                raise auth_exceptions.OAuthError(
                    "This account is already linked to this provider. "
                    "Sign in with that account or unlink it first.",
                    code="provider_already_linked",
                )
            await OAuthAccount.objects(session).create(
                user_id=existing.id,
                provider=provider,
                provider_user_id=provider_user_id,
                provider_email=email,
            )
            logger.info(
                "OAuth identity auto-linked for user %s with %s",
                existing.id, provider,
            )
            return existing
        raise auth_exceptions.OAuthError(
            "An account with this email address already exists. "
            "Log in to it, then link this provider from your account.",
            code="account_exists",
        )
```

`email` is already normalized at the top of the function. `email_verified` is checked before this block; a false value has already raised `no_verified_email`.

- [ ] **Step 5: Run the tests in both modes**

Run:
`docker compose exec app python -m pytest auth/tests/test_oauth.py -q -k auto_link`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest auth/tests/test_oauth.py -q -k auto_link`
Expected: PASS in both modes.

- [ ] **Step 6: Commit**

```bash
git add template/app/djast/settings.py.jinja template/app/auth/utils/oauth.py \
  template/app/auth/tests/test_oauth.py
git commit -m "Auto-link a verified social login to an existing account"
```

---

## Task 2: Refusal conditions and the manual fallback

**Files:**
- Modify: `template/app/auth/tests/test_oauth.py`
- Modify: `template/app/auth/utils/oauth.py` only if a new test exposes a gap.

**Interfaces:**
- Consumes: the auto-link branch from Task 1.
- The existing `link_oauth_account` path is unchanged.

- [ ] **Step 1: Rename the unverified-local test and keep its assertion**

Rename `test_oauth_refuses_to_link_an_unverified_account` to `test_oauth_refuses_to_auto_link_an_unverified_account`. It already signs up `victim@gmail.com` without verifying and expects `account_exists`; keep that.

- [ ] **Step 2: Add the inactivity test**

```python
@pytest.mark.asyncio
async def test_oauth_refuses_to_auto_link_an_inactive_account(oauth_client, db_session):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    user = await User.objects(db_session).get(id=user_id)
    await user.update(db_session, is_active=False)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    _assert_refused(resp, "account_inactive")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None
```

- [ ] **Step 3: Add the unverified-provider test**

```python
@pytest.mark.asyncio
async def test_oauth_refuses_to_auto_link_an_unverified_provider_email(
    oauth_client, db_session,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": False, "name": "Jane",
    })

    _assert_refused(resp, "no_verified_email")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None
```

- [ ] **Step 4: Add the second-identity-on-the-same-provider test**

```python
@pytest.mark.asyncio
async def test_oauth_refuses_a_second_identity_on_the_same_provider(
    oauth_client, db_session,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    await OAuthAccount.objects(db_session).create(
        user_id=user_id, provider="google", provider_user_id="g-old",
        provider_email="jane@gmail.com",
    )

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-new", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    _assert_refused(resp, "provider_already_linked")
    rows = await OAuthAccount.objects(db_session).filter(user_id=user_id).all()
    assert len(rows) == 1
```

- [ ] **Step 5: Add the manual-setting independence test**

```python
@pytest.mark.asyncio
async def test_auto_link_still_requires_verification_when_manual_linking_does_not(
    oauth_client, db_session, monkeypatch,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "victim@gmail.com")
    monkeypatch.setattr(settings, "OAUTH_LINK_REQUIRE_VERIFIED_EMAIL", False)

    state = await _store_oauth_state("google", browser=client)
    resp = await _do_oauth_callback(client, "google", state, profile={
        "sub": "g-victim", "email": "victim@gmail.com",
        "email_verified": True, "name": "Victim",
    })

    _assert_refused(resp, "account_exists")
    assert await OAuthAccount.objects(db_session).get(user_id=user_id) is None
```

- [ ] **Step 6: Add the closed-signup test**

```python
@pytest.mark.asyncio
async def test_auto_link_works_with_signup_closed(
    oauth_client, db_session, monkeypatch,
):
    client, mode = oauth_client
    user_id = await _signup_with_email(client, mode, "jane@gmail.com")
    await _verify_email(db_session, user_id)
    monkeypatch.setattr(settings, "ALLOW_SIGNUP", False)

    token = await _do_oauth_flow(client, "google", profile={
        "sub": "g-jane", "email": "jane@gmail.com",
        "email_verified": True, "name": "Jane",
    })

    assert await _me_id(client, token) == user_id
```

- [ ] **Step 7: Run the whole OAuth test file in both modes**

Run:
`docker compose exec app python -m pytest auth/tests/test_oauth.py -q`
`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest auth/tests/test_oauth.py -q`
Expected: PASS in both modes. If an inactivity or second-identity test fails, fix the corresponding branch added in Task 1 before continuing.

- [ ] **Step 8: Commit**

```bash
git add template/app/auth/tests/test_oauth.py template/app/auth/utils/oauth.py
git commit -m "Cover the OAuth auto-link refusal conditions"
```

---

## Task 3: Documentation

**Files:**
- Modify: `docs/auth.md`
- Modify: `docs/security.md`
- Modify: `template/prod.env.example.jinja`

- [ ] **Step 1: Rewrite the account-linking section**

In `docs/auth.md`, replace “A social login never joins an existing account.” and the surrounding manual-only text with:

```markdown
A social login joins an existing account only when both sides prove the
address: the provider is authoritative for it (`@gmail.com`, a Google
Workspace account with `hd`, or a GitHub address marked verified), the
provider reports it verified, and the account already has that exact address
marked verified. Then the provider identity is linked and the user is signed
in. In every other case the callback answers `account_exists` and creates
nothing; the user logs in and links the provider manually.

`OAUTH_AUTO_LINK_VERIFIED_EMAIL` (default `true`) turns the automatic join
off. It needs a verified address on the account, so a project with
`EMAIL_VERIFICATION="none"` never auto-links. The manual setting
`OAUTH_LINK_REQUIRE_VERIFIED_EMAIL` does not loosen the automatic rule.
```

Add a line to the callback-errors prose: `provider_already_linked` also covers a login that would add a second identity on the same provider. Keep the existing `account_exists` row.

- [ ] **Step 2: Update the security document**

In `docs/security.md`, replace the “No automatic linking” paragraph with one that states the six conditions, the pre-hijacking reason, the residual risks (address reassignment, shared mailboxes, 2FA if an app adds it), and the recovery by password reset (DEC-044). Add `OAUTH_AUTO_LINK_VERIFIED_EMAIL` to the configuration reference (default `true`) and a production-checklist item:

```markdown
- [ ] `OAUTH_AUTO_LINK_VERIFIED_EMAIL` matches your product: on joins a provider login only when both addresses are verified; off requires the logged-in link flow.
```

- [ ] **Step 3: Document the environment setting**

In `template/prod.env.example.jinja`, after `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL`:

```bash
# Join an existing account on a social login when both addresses are verified.
# OAUTH_AUTO_LINK_VERIFIED_EMAIL=true
```

- [ ] **Step 4: Check the rendered settings compile**

Run:
`docker compose exec app python -m compileall -q djast/settings.py`
Expected: no output, exit 0.

- [ ] **Step 5: Commit**

```bash
git add docs/auth.md docs/security.md template/prod.env.example.jinja
git commit -m "Document verified-email OAuth auto-linking"
```

---

## Task 4: Fresh review before the full suite

- [ ] **Step 1: Prepare the review package**

Run the `review-package` script with the merge base and `HEAD`, as in the previous round.

- [ ] **Step 2: Dispatch one fresh reviewer**

Give it the package, this plan, the Review Focus verbatim, and the ledger. It must not modify files, write `proto/`, or commit.

- [ ] **Step 3: Fix Critical and Important findings only**

Each fix starts with a failing test, then the code, then the targeted tests. Record each in the ledger. Defer Minor findings to the final message.

- [ ] **Step 4: Commit the review fixes**

```bash
git add <the files the fixes touched>
git commit -m "Address the auto-link review findings"
```

---

## Task 5: Full suite once

- [ ] **Step 1: Regenerate the instance from the branch**

Run `make dev` and `docker compose up -d --build`; the generated copy must match the branch, not the earlier copied files.

- [ ] **Step 2: Run the four configurations**

```bash
docker compose exec app python -m pytest
docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest
docker compose exec app sh -c 'TEST_DATABASE_URL="postgresql+asyncpg://$DB_USER:$DB_PASSWORD@db:5432/test_db" python -m pytest'
docker compose exec -e AUTH_USER_MODEL_TYPE=email app sh -c 'TEST_DATABASE_URL="postgresql+asyncpg://$DB_USER:$DB_PASSWORD@db:5432/test_db" python -m pytest'
```

Expected: all pass in both modes on SQLite and Postgres. Fix any failure in the task that owns it, with a regression test, then rerun the full suite.

- [ ] **Step 3: Commit only if a fix was needed**

```bash
git add <files>
git commit -m "Fix full-suite failure in <area>"
```

---

## Task 6: Records and PR

- [ ] **Step 1: Add DEC-050**

```markdown
## DEC-050 — OAuth auto-links an existing account only when both sides verify the address (2026-12-13)
**Status:** standing; amends DEC-017
**Decision:** A social login joins an existing account when `OAUTH_AUTO_LINK_VERIFIED_EMAIL` is on (default), the provider is authoritative for the address, the provider reports it verified, the account has that exact address marked verified, the account is active, and it has no other identity on that provider. Every other case keeps `account_exists`; the manual link flow remains. Auto-linking always requires the local verification, even when `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false`.
**Why:** The owner wants the expectation most users have without reopening the pre-hijacking route (OIDC Core §5.7; Sudhodanan & Paverd, USENIX Security 2022). The conditions are the ones DEC-013 used. A password reset still removes linked providers (DEC-044), so recovery exists. What would change our mind: a real account-takeover report through a provider we treat as authoritative.
**Alternatives considered:** Keep manual-only (DEC-017): safe but surprising; the user logs in and clicks Link. Auto-link on a bare email match: unsafe. Default off: no behavior change, but most projects never get the expected behavior.
**Owner:** Greg (AGTGreg)
**Looking back:** _blank at decision time — fill once the outcome is known._
```

- [ ] **Step 2: Update `proto/IDEAS.md`**

Add the deferred notification:

```markdown
## Notify the user when a social login auto-links (2026-12-13)
Auto-linking is silent; a mail to the verified address would reduce surprise. Parked to keep the first feature small; the log names the user id and provider.
```

- [ ] **Step 3: Update `proto/STATE.md`**

Set the Roadmap position to `v0.3.0: verified-email OAuth auto-linking (MINOR)`, the Milestone to the six tasks checked off, Next to the PR, Standing to the branch and DEC-050, Waiting on to the owner's merge, and the date.

- [ ] **Step 4: Write the worklog entry**

Use the real short hashes. Tags `auth`, `docs`, `workspace`. Open state: PR link, `v0.3.0` not tagged.

- [ ] **Step 5: Check and commit**

Run `sh proto/bin/check`; commit `Record the OAuth auto-link feature`.

- [ ] **Step 6: Push and open the PR**

```bash
git push -u origin feat/oauth-auto-link-verified-email
gh pr create --base master --head feat/oauth-auto-link-verified-email \
  --title "OAuth: auto-link a verified social login" \
  --body "Adds OAUTH_AUTO_LINK_VERIFIED_EMAIL (default on). A social login joins an existing account only when the provider is authoritative for the address, the provider reports it verified, the account has that address verified, the account is active, and it has no other identity on that provider. Every other case keeps the manual link flow. Tests cover the six conditions, the opt-out, closed signup and the manual fallback; docs cover the residual risks. MINOR feature."
```

If `gh` is not authenticated, report the compare URL and stop there.

---

## Self-Review

- **Spec coverage:** the setting, the safe branch, all six conditions, the manual fallback, docs and tests each have a task or a step.
- **Type consistency:** the setting name is the same in settings, tests, docs and the env example; `account_inactive` and `provider_already_linked` are existing error codes.
- **Review Focus:** every line has a test in Task 1 or Task 2.
- **Proportion:** the plan names the exact test cases and the one code branch; the body is left to the executor.

---

## Release notes for v0.3.0

**Release type:** MINOR. This release contains the `v0.2.1` fixes plus the verified-email OAuth auto-link feature.

**OAuth auto-linking.** `OAUTH_AUTO_LINK_VERIFIED_EMAIL` (default `true`) joins an existing account on a social login when the provider is authoritative for the address, the provider reports it verified, the account has that exact address marked verified, the account is active, and it has no other identity on that provider. Every other case keeps the logged-in link flow and the `account_exists` answer. The setting does not loosen when `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false`; auto-linking always needs a verified local address. With `EMAIL_VERIFICATION="none"` no address is verified, so the feature stays dormant. Set the setting to `false` to keep the manual-only behaviour.

**Fixes from v0.2.1.** Email failure logs name the exception type and traceback frames, not the recipient or the SMTP text; the taskiq worker follows the same rule. The OAuth callback caps its `error` query parameter at 64 characters. A failed verification resend answers 503 with CORS headers instead of an unhandled 500. Three review tests cover bulk-delete survival, staff privilege-flag values and the read-only Enum registration. Docs updated. The database driver error log stays parked.

**Existing projects:** run `copier update`. No migration is needed. Review `OAUTH_AUTO_LINK_VERIFIED_EMAIL` in the updated `prod.env.example` and set it to `false` if the project must keep manual linking. The v0.2.1 fixes need no configuration change.

**Constraints:** refreshed on a no-cache build; the freeze matches the committed `template/app/constraints.txt`.
