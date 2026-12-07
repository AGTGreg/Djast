# Social login linking and email case: implementation plan

**Date:** 2026-12-07 · **Status:** implemented on branch `fix/oauth-linking-email-case` (DEC-013, DEC-014), pushed as PR #27. After the whole-branch review the owner changed two rules (DEC-014): a social login creates an account only for an address the provider vouches for, and a completed password reset verifies the address. Google's `email_verified` is checked only for a new identity, so Task 2's fetcher-side refusal below is superseded. This repo is public and this file describes a weakness: it is published only with its fix, on the owner's go (AGENTS.md → Hard rules).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A social login joins an existing account only when both sides prove control of the email address, and email addresses match whatever their letter case.

**Architecture:** Each provider's profile fetcher reports whether the provider vouches for the address (`email_authoritative`). `get_or_create_oauth_user` links a new provider identity to an existing account only when that flag is true and the account's own `EmailAddress` row is already verified; otherwise it refuses, and it never creates a second account for a taken address. Email addresses are lowercased at the model attribute, so every write path stores them in lowercase, and every lookup of a typed address lowercases it first.

**Tech Stack:** FastAPI, SQLAlchemy 2 async (aiosqlite, asyncpg), Authlib + httpx for OAuth, pytest-asyncio.

**Spec:** the auth audit of 2026-12-07 and its standards check (owner chat), and the owner's choice of approach A ("link only when it's safe"), checked against:
- OpenID Connect Core §5.7: `email` *"MUST NOT be used as unique identifier"*; only issuer + `sub` is stable.
- Sudhodanan & Paverd, USENIX Security 2022 (the "Classic-Federated Merge" pre-hijacking attack): when merging, *"the service must ensure that the user currently controls both accounts"*.
- Google, [Verify the Google ID token](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token): Google is authoritative when *"`email` has a `@gmail.com` suffix"* or *"`email_verified` is true and `hd` is set"*. Otherwise *"ownership of the third party email account may have since changed"*.
- GitHub REST API, emails endpoints: each address carries `verified`.
- django-allauth, [Email → Case Sensitivity](https://docs.allauth.org/en/latest/account/email.html): case-insensitive lookups *"led to subtle bugs"*, so *"email addresses are now always stored as lower case"*.

**Evidence the defects are real:**
- Reproduced on the running test instance during the audit: a password signup with the victim's address, never verified; the victim then signs in with Google using that address and lands in that account, while the signup's password still works.
- Read in the code: `get_or_create_oauth_user` (`app/auth/utils/oauth.py`) links to any account with the address and then marks it verified; `_fetch_google_profile` never reads `email_verified`; `_fetch_github_profile` uses the profile's `email` field without checking that it is verified; `normalize_email` (`app/auth/models.py`) lowercases only the domain; login, the signup duplicate check and forgot-password look addresses up as typed.

## Decision to record (DEC-013, proposed)

1. A new provider identity links to an existing account only when the provider is authoritative for the address (Google: Gmail, or `email_verified` with `hd`; GitHub: an address from its emails list marked verified) **and** that account's `EmailAddress` row for the address is verified. Otherwise the callback answers 400. Returning identities (an existing `OAuthAccount`) sign in as before.
2. An address is marked verified only through the email token or an authoritative provider. A new social account's address is verified only when the provider is authoritative.
3. Google logins whose email Google reports as unverified are refused. GitHub's address comes only from its verified emails list.
4. Email addresses are stored and compared in lowercase, the whole address.

Alternatives considered:
- **B: A plus a "connect a provider" flow for logged-in users.** Most complete; a new endpoint and frontend work for every project. Parked in `proto/IDEAS.md`.
- **C: never link automatically** (allauth's default). Safest; drops the convenience the owner wants to keep.
- **Compare case-insensitively but keep the typed case.** allauth used this and dropped it (quoted above).

## Global Constraints

- Edit the template under `{{ project_pascal }}/`; generate the throwaway instance with `make dev`. Python runs in the instance's `app` container (`docker compose exec app python -m pytest …`, paths from `/app`).
- Branch `fix/oauth-linking-email-case` from `chore/log-pr-26-merge` (= `master` bc14bd7 plus the PR #26 log entry, which rides along). One PR to `master`, merged with a merge commit. Not stacked on any other PR.
- **Do not push or open the PR until the owner agrees to publish it.**
- No committed file (code, comments, tests, skip reasons, docs, worklog) names or describes any other unfixed audit finding.
- Error copy, exact:
  - Google email not verified: `Google account email address is not verified.`
  - Link refused: `An account with this email address already exists. Log in with your password, or reset it.`
- Google's `email_verified` counts as verified only when it is `True` or the string `"true"`. Never by truthiness.
- Returning users (an existing `OAuthAccount` for provider + provider user id) sign in exactly as before, whatever their address's state.
- Worklog `Commits:` lines carry real short hashes: commit the work, then the log.

## Review Focus

1. **An account created outside signup, which has no `EmailAddress` row** (by `createsuperuser` or the admin, which call `create_user` on the model directly). A social login with that address is refused: no link, no second account, no 500, in both auth modes. → Task 3.
2. **A user linked before this change whose address is unverified** signs in again with the same provider: still signs in. → Task 3.
3. **The account's address has different letter case from the provider's** (`Jane@Gmail.com` vs `jane@gmail.com`): links when the other conditions hold. → Task 3.
4. **Google sends `email_verified` as the string `"false"`, or leaves it out:** refused. → Task 2.
5. **Existing projects hold addresses with capitals:** lookups now lowercase the input, so such rows stop matching until the one-off `UPDATE` in the release notes runs. No test is possible in the template; the release notes carry it. → Task 4.

---

### Task 1: Email addresses are lowercase everywhere

**Files:**
- Modify: `{{ project_pascal }}/app/auth/models.py` (`normalize_email` about line 57; `AbstractEmailUser`, `AbstractDjangoUser`, `EmailAddress`)
- Modify: `{{ project_pascal }}/app/auth/utils/auth_backend.py` (`create_user` duplicate check about line 514; `authenticate_user` lookup about line 571)
- Modify: `{{ project_pascal }}/app/auth/views.py` (`forgot_password` lookup about line 379)
- Test: `app/auth/tests/test_models.py`, `app/auth/tests/test_views.py`, `app/auth/tests/test_password_reset.py`

**Interfaces:**
- Produces: `AbstractBaseUser.normalize_email(email: str | None) -> str`: strips and lowercases the whole address; `None` and `""` give `""`.
- Produces: every assignment to `User.email` and `EmailAddress.email` stores `normalize_email(value)`, through SQLAlchemy `@validates("email")` on `AbstractEmailUser`, `AbstractDjangoUser` and `EmailAddress`. This covers `create_user`, OAuth, `createsuperuser` and the admin's `setattr` updates.

- [x] **Step 1: Write the failing model tests** in `test_models.py`

```python
def test_normalize_email_lowercases_the_whole_address():
    assert User.normalize_email("  Jane.Doe@Example.COM ") == "jane.doe@example.com"
    assert User.normalize_email(None) == ""
    assert User.normalize_email("") == ""


def test_email_is_lowercased_on_every_assignment():
    user = User(email="Jane@Example.com")
    assert user.email == "jane@example.com"
    user.email = "MIXED@Case.org"            # how the admin's update sets it
    assert user.email == "mixed@case.org"
    assert EmailAddress(email="Jane@X.com", user_id=1).email == "jane@x.com"
```

The second test is also the check that a validator declared on the abstract classes reaches the concrete `User`.

- [x] **Step 2: Write the failing behaviour tests**

In `test_views.py`, email mode only (`pytest.skip("the email is the login name only in email mode")` in django mode):
- `test_login_matches_email_in_any_case`: sign up `Jane.<hex>@Example.com`, log in with the address upper-cased → 200.
- `test_signup_rejects_same_email_in_other_case`: sign up `jane.<hex>@example.com`, sign up again with it upper-cased → 400, `detail == "This user already exists."`.

In `test_password_reset.py`, both modes, in the style of `test_forgot_password_sends_email`:
- `test_forgot_password_matches_email_in_any_case`: sign up, then `forgot-password` with the address upper-cased → `send_template_email` called once, to the lowercase address.

- [x] **Step 3: Run them and watch them fail**

Run: `docker compose exec app python -m pytest auth/tests -q -k "lowercase or any_case or other_case"` (and with `-e AUTH_USER_MODEL_TYPE=email`)
Expected: the model tests fail (the part before the @ keeps its case); login 401; the second signup returns 201, a second account; the reset mail is not sent.

- [x] **Step 4: Implement**

`normalize_email` per the interface; the three `@validates("email")` methods; normalize the typed address at the three lookups (in `create_user` and `authenticate_user` only when `User.USERNAME_FIELD == "email"`). Then grep `app/` for other lookups of a typed address (`get(email=`, `filter(email=`, `exists(email=`, `USERNAME_FIELD`) and normalize any you find.

- [x] **Step 5: Run the auth suite, both modes**

Run: `docker compose exec app python -m pytest auth/tests -q` and with `-e AUTH_USER_MODEL_TYPE=email`
Expected: all pass.

- [x] **Step 6: Commit**

```bash
git commit -m "Email addresses are stored and matched in lowercase"
```

### Task 2: Trust only what the provider vouches for

**Files:**
- Modify: `{{ project_pascal }}/app/auth/utils/oauth.py` (`_fetch_google_profile`, `_fetch_github_profile`, `handle_callback`)
- Test: `app/auth/tests/test_oauth.py`

**Interfaces:**
- Produces: both fetchers return `{"provider_user_id": str, "email": str, "name": str, "email_authoritative": bool}`.
  - Google: raise `OAuthError("Google account email address is not verified.")` unless `email_verified` is `True` or `"true"`. `email_authoritative` = the address ends in `@gmail.com` or `hd` is present and non-empty.
  - GitHub: always fetch the emails list; take the primary verified address, else the first verified one; never use the profile's `email` field. `email_authoritative` = `True`.
- Produces: `get_or_create_oauth_user` gains a required keyword parameter `email_authoritative: bool`, unused until Task 3, and `handle_callback` passes `email_authoritative=profile["email_authoritative"]`.
- Produces (test helpers): `_mock_google_oauth(profile: dict = GOOGLE_PROFILE)`, `_do_oauth_callback(client, provider, state, profile: dict | None = None, emails: list | None = None)`, `_do_oauth_flow(client, provider, profile: dict | None = None, emails: list | None = None)`. `profile` replaces the Google userinfo JSON or GitHub's user JSON; `emails` replaces GitHub's emails list.

- [x] **Step 1: Update the helpers and fixtures, then write the failing tests**

Add the parameters above, and `"email_verified": True` to `GOOGLE_PROFILE`, so the existing Google tests keep passing once the check exists. Then:

```python
@pytest.mark.parametrize("flag", [False, "false", None])
async def test_google_unverified_email_is_refused(oauth_client, flag):
    # client, state: as in the existing callback tests
    profile = {**GOOGLE_PROFILE, "email_verified": flag}
    if flag is None:
        del profile["email_verified"]                   # Google left it out
    resp = await _do_oauth_callback(client, "google", state, profile=profile)
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Google account email address is not verified."
    # and no User exists with GOOGLE_PROFILE["email"]


async def test_github_uses_only_a_verified_address(oauth_client, db_session):
    profile = {**GITHUB_PROFILE, "email": "claimed@example.com"}
    emails = [
        {"email": "claimed@example.com", "primary": True, "verified": False},
        {"email": "real@example.com", "primary": False, "verified": True},
    ]
    # full flow → the new user's email is "real@example.com"


@pytest.mark.parametrize("email,hd,expected", [
    ("jane@gmail.com", None, True),
    ("jane@corp.example", "corp.example", True),
    ("jane@example.com", None, False),
])
async def test_google_authority(email, hd, expected):
    # call _fetch_google_profile with httpx patched to return
    # {"sub": "s", "email": email, "email_verified": True, "hd": hd}
    assert profile["email_authoritative"] is expected
```

- [x] **Step 2: Run them and watch them fail**

Run: `docker compose exec app python -m pytest auth/tests/test_oauth.py -q -k "unverified or verified_address or authority"`
Expected: unverified Google gets 302; the GitHub user gets `claimed@example.com`; `KeyError: 'email_authoritative'`.

- [x] **Step 3: Implement** the two fetchers and the `handle_callback` argument per the interface.

- [x] **Step 4: Run `auth/tests/test_oauth.py`, both modes.** Expected: all pass.

- [x] **Step 5: Commit**

```bash
git commit -m "OAuth: refuse unverified Google emails, use only GitHub's verified addresses"
```

### Task 3: Link only when both sides prove the address

**Files:**
- Modify: `{{ project_pascal }}/app/auth/utils/oauth.py` (`get_or_create_oauth_user`)
- Test: `app/auth/tests/test_oauth.py`

**Interfaces:**
- Consumes: `email_authoritative` from Task 2; `normalize_email` and the lowercase writes from Task 1.
- Produces: `get_or_create_oauth_user(session, provider, provider_user_id, email, name, email_authoritative: bool) -> User`, with this order:
  1. An `OAuthAccount` for (provider, provider_user_id) exists → return its active user, as today.
  2. Find the account holding the address: the user of the `EmailAddress` row with that address if there is one, else the `User` with that email. If one exists: inactive → `"Account is deactivated."` as today; link (create the `OAuthAccount`, change nothing on `EmailAddress`) only when `email_authoritative` is true and that row exists, belongs to that user and is verified; otherwise raise `OAuthError` with the link-refused copy. Never fall through to step 3.
  3. No account → create the user, the `OAuthAccount`, and `EmailAddress(verified=email_authoritative, primary=True)`.

- [x] **Step 1: Replace `test_oauth_callback_links_to_existing_user` with the failing tests**

It links an unverified `@example.com` account, which is now refused. A shared helper `_signup_with_email(client, mode, email) -> user_id` signs up in either mode, and a helper sets that user's `EmailAddress.verified` through `db_session`. Tests, both modes:
- `test_oauth_refuses_to_link_an_unverified_account`: sign up with `victim@gmail.com`, never verify; Google profile `{"sub": "g-victim", "email": "victim@gmail.com", "email_verified": True, "name": "V"}` → 400 with the link-refused copy; no `OAuthAccount` for that user; the row is still unverified.
- `test_oauth_links_a_verified_account_when_provider_is_authoritative`, parametrized over `("Jane@Gmail.com", "jane@gmail.com", None)` and `("jane@corp.example", "JANE@corp.example", "corp.example")` (local address, provider address, `hd`): sign up with the first, verify it, sign in with Google → `/users/me` id is the signup's id.
- `test_oauth_refuses_to_link_when_google_is_not_authoritative`: local `jane@example.com`, verified; Google `jane@example.com`, verified, no `hd` → 400.
- `test_github_links_a_verified_account`: local `github_user@example.com`, verified; default GitHub mocks → links.
- `test_oauth_refuses_an_account_without_an_email_record`: `await User.create_user(db_session, ...)` with `nobody@gmail.com` and no `EmailAddress` row; Google with that address → 400; still exactly one `User` with that email; no `OAuthAccount`.
- `test_returning_oauth_user_with_unverified_address_still_signs_in`: create a user, an unverified `EmailAddress`, and an `OAuthAccount("google", GOOGLE_PROFILE["sub"])` directly → the full Google flow succeeds as that user. This one passes before the change; it guards the unchanged path.
- `test_new_oauth_user_is_verified_only_when_authoritative`: Google `fresh@gmail.com` → row verified; Google `fresh@example.com` (no `hd`) → not verified; GitHub default → verified.

- [x] **Step 2: Run them and watch them fail**

Run: `docker compose exec app python -m pytest auth/tests/test_oauth.py -q`
Expected: the unverified, not-authoritative and no-record tests get 302 and link; `fresh@example.com` is verified; the returning-user test passes.

- [x] **Step 3: Implement** `get_or_create_oauth_user` per the interface.

- [x] **Step 4: Run the whole auth suite, both modes.** Expected: all pass.

- [x] **Step 5: Commit**

```bash
git commit -m "OAuth: link to an existing account only when both sides prove the address"
```

### Task 4: Docs, record, verify, prepare the PR

**Files:**
- Modify: `{{ project_pascal }}/docs/auth.md` ("How the flow works" step 4; "Account linking"; one line on email case), `{{ project_pascal }}/docs/security.md` (the "Auto-linking by email" paragraph)
- Modify: `proto/decisions.md` (DEC-013), `proto/IDEAS.md` (approach B), `proto/WORKLOG.md`, `proto/STATE.md`, this file (checkboxes)

- [x] **Step 1: Docs.** Replace the auto-linking text with the rule:
  - A social login joins an existing account only when the provider vouches for the address (Google: a Gmail address, or a Workspace account, which Google marks with `hd`; GitHub: a verified address) and the account's address is already verified. Otherwise the callback answers 400 with the link-refused copy. The user logs in with the password (or resets it), verifies the address with `/resend-verification`, then signs in with the provider again.
  - `/resend-verification` works in every `EMAIL_VERIFICATION` mode, but with `"none"` signup sends no verification mail, so a frontend that wants linking offers the resend button.
  - A new social account's address counts as verified only when the provider vouches for it. Google logins with an unverified email are refused.
  - Email addresses are stored and compared in lowercase.
  - Remove security.md's claim that OAuth users are auto-verified because the provider confirmed their email.

- [x] **Step 2: Record.** DEC-013 from "Decision to record". In `IDEAS.md`: "A 'connect a provider' flow for logged-in users (approach B)", parked 2026-12-07, from DEC-013.

- [x] **Step 3: Full suite, SQLite and Postgres, both auth modes.** Expected: the same pass/skip counts as `master` plus the new tests, minus the replaced one.

- [x] **Step 4: Real-path check on a fresh instance** (`make dev`, `docker compose up --build`, migrations): over HTTP, sign up `Jane.Case@Example.com`, log in as `jane.case@example.com` → 200; `forgot-password` with `JANE.CASE@EXAMPLE.COM` → the reset mail goes to `jane.case@example.com` (console backend). The OAuth rule has no real-provider check here; its tests mock the providers.

- [x] **Step 5: Whole-branch review**, then fix forward on any finding that is upheld.

- [x] **Step 6: Log it.** Worklog entry (tags `auth`, `docs`; name DEC-013; Focus line: owner request, not a milestone item; Open state: not pushed, waiting on the owner's go). Update STATE. Correct `viking://resources/web/jwt-auth-for-api-backends.md`, whose OAuth line describes auto-linking by email as safe.

- [x] **Step 7: Stop for the owner.** Push and open the PR only on their go. PR body:
  - Behaviour change: social logins no longer link into an account whose address isn't verified, or when the provider doesn't vouch for the address. It lands in `v0.2.0` if merged before the tag.
  - Projects generated from `v0.1.0` cannot `copier update`. They port the changes to `models.py`, `auth_backend.py`, `views.py` and `oauth.py` by hand, then lowercase their stored addresses. First look for addresses that differ only in case and resolve them by hand, because the unique rule rejects the update while they exist:

```sql
SELECT lower(email), count(*) FROM auth_email_address GROUP BY 1 HAVING count(*) > 1;
SELECT lower(email), count(*) FROM auth_user WHERE email <> '' GROUP BY 1 HAVING count(*) > 1;
UPDATE auth_email_address SET email = lower(email);
UPDATE auth_user SET email = lower(email);
```
