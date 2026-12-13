# Auth

This document covers user models, authentication endpoints, token lifecycle, email verification, password reset, OAuth2, and security configuration.

**Files:** `app/auth/models.py`, `app/auth/views.py`, `app/auth/schemas.py`, `app/auth/utils/`, `app/djast/settings.py`

---

## Overview

- JWT access tokens + rotating refresh tokens stored in HTTP-only cookies.
- Two user model types: Django-style (username) or email-based — controlled by a single setting.
- Django-compatible password hashing (PBKDF2-SHA256) — works with existing Django databases.
- Optional OAuth2 social login (Google, GitHub) — disabled by default.
- Configurable email verification (`"mandatory"`, `"optional"`, `"none"`) with HMAC-based tokens.
- Password reset flow with secure one-time tokens.
- Security layers: token blacklisting via Redis, brute-force protection, rate limiting.

---

## Choosing a User Model

Set `AUTH_USER_MODEL_TYPE` in your environment (or `dev.env`):

| Value | User model | Login field | Extra fields |
|-------|-----------|------------|--------------|
| `"django"` (default) | `AbstractDjangoUser` | `username` | `email`, `first_name`, `last_name` |
| `"email"` | `AbstractEmailUser` | `email` | (none) |

Both models share a common base (`AbstractBaseUser`) that provides `password`, `is_active`, `is_staff`, `is_superuser`, `date_joined`, and `last_login`.

The Django model is fully compatible with Django's `auth_user` table. If you have an existing Django database with users, Djast can authenticate against it — the password hashing format (`pbkdf2_sha256`) is identical.

Switch this **before running your first migration** — changing it later requires a migration to alter the `auth_user` table.

```bash
# dev.env
AUTH_USER_MODEL_TYPE=email   # or "django"
```

---

## Endpoints

All endpoints are mounted at `{APP_PREFIX}/auth` (default: `/api/v1/auth`). Every endpoint is rate-limited.

| Method | Path | Auth | Description |
|--------|------|:----:|-------------|
| POST | `/signup` | No | Create a new user |
| POST | `/token` | No | Login (returns access token + sets refresh cookie) |
| POST | `/refresh` | No | Rotate refresh token and get a new access token |
| POST | `/change-password` | Yes | Change password (revokes all sessions) |
| POST | `/set-password` | Yes | Set password for OAuth-only users |
| POST | `/logout` | Yes | Logout current device |
| POST | `/logout-all` | Yes | Logout all devices |
| POST | `/deactivate` | Yes | Deactivate account and revoke all sessions |
| GET | `/users/me` | Yes | Get current user info |
| POST | `/verify-email` | No | Verify email address with HMAC token |
| POST | `/resend-verification` | Yes | Resend verification email (5-min cooldown; answers 503 when a direct send fails) |
| POST | `/forgot-password` | No | Request a password reset email |
| POST | `/reset-password` | No | Reset password with HMAC token |
| GET | `/oauth/{provider}/authorize` | No | Redirect to OAuth provider |
| GET | `/oauth/{provider}/callback` | No | Handle OAuth callback |
| POST | `/oauth/token` | No | Exchange one-time OAuth code for tokens |
| GET | `/oauth/links` | Yes | List the providers linked to the logged-in user |
| POST | `/oauth/{provider}/link` | Yes | Start linking a provider to the logged-in user |
| DELETE | `/oauth/{provider}/link` | Yes | Unlink a social account |

### Signup

```bash
# Django mode
curl -X POST http://localhost:8001/api/v1/auth/signup \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "Secret1!xx", "email": "alice@example.com"}'

# Email mode
curl -X POST http://localhost:8001/api/v1/auth/signup \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "password": "Secret1!xx"}'
```

Response (201):
```json
{"user_id": 1}
```

Signup can be disabled entirely by setting `ALLOW_SIGNUP=false`. Social logins then create no account either; an account that already exists still signs in with its linked provider.

### Login

```bash
# Django mode (OAuth2 form)
curl -X POST http://localhost:8001/api/v1/auth/token \
  -d "username=alice&password=Secret1!xx"

# Email mode
curl -X POST http://localhost:8001/api/v1/auth/token \
  -d "email=alice@example.com&password=Secret1!xx"
```

Response (200):
```json
{"access_token": "eyJ...", "token_type": "bearer", "expires_in": 1800}
```

`expires_in` is the access token lifetime in seconds (default: 1800 = 30 minutes). Clients can use this to proactively refresh before expiration instead of waiting for a 401.

The response also sets a `refresh_token` HTTP-only cookie scoped to the auth path. Clients don't need to manage refresh tokens manually — the browser handles it.

### Refresh

```bash
curl -X POST http://localhost:8001/api/v1/auth/refresh \
  --cookie "refresh_token=eyJ..."
```

Returns a new access token and rotates the refresh cookie. Old refresh tokens are single-use — reusing one outside the grace period revokes all sessions for that user (replay detection).

### Logout

```bash
# Single device
curl -X POST http://localhost:8001/api/v1/auth/logout \
  -H "Authorization: Bearer eyJ..." \
  --cookie "refresh_token=eyJ..."

# All devices
curl -X POST http://localhost:8001/api/v1/auth/logout-all \
  -H "Authorization: Bearer eyJ..."
```

### Change Password

```bash
curl -X POST http://localhost:8001/api/v1/auth/change-password \
  -H "Authorization: Bearer eyJ..." \
  -H "Content-Type: application/json" \
  -d '{"old_password": "Secret1!xx", "new_password": "NewPass1!yy"}'
```

This revokes all sessions across all devices after changing the password.

### Current User

```bash
curl http://localhost:8001/api/v1/auth/users/me \
  -H "Authorization: Bearer eyJ..."
```

---

## Email Verification

Controlled by the `EMAIL_VERIFICATION` setting:

| Value | Behavior |
|-------|----------|
| `"none"` (default) | No verification emails sent. Users can log in immediately. |
| `"optional"` | Verification email sent on signup, but login is allowed without it. |
| `"mandatory"` | Verification email sent on signup. Users **cannot log in** until verified (login returns 403). |

```bash
# dev.env
EMAIL_VERIFICATION=mandatory
```

### How it works

Verification status is tracked in the `EmailAddress` model (table: `auth_email_address`), separate from the User model. This follows the django-allauth pattern and keeps `AbstractDjangoUser` fully Django-compatible.

- On signup, if the user provides an email, an `EmailAddress` record is created with `verified=False`.
- If `EMAIL_VERIFICATION` is not `"none"`, a verification email is sent automatically.
- A new social account's address is verified: one is created only when the provider vouches for the address (see [Account linking](#account-linking)).
- A completed password reset marks the address verified, since the reset link reached the mailbox.
- Accounts made with `python manage.py createsuperuser` or created in the admin panel get no `EmailAddress` record. For them `/resend-verification` answers 400 `No email address to verify.`, and forgot-password sends no mail (it still gives its usual answer). To fix that, add an `EmailAddress` row for the account in the admin panel (under Auth) with its address and `verified` checked. The row must hold the same address as the account: when the two differ, forgot-password mails neither.
- Email addresses are stored and compared in lowercase, the whole address: someone who signs up as `Jane@Example.com` logs in and resets the password as `jane@example.com`.

Verification tokens are HMAC-based (no database storage). They encode the user ID and a timestamp, signed with a hash of the user's current state (password, address, verification status). This means tokens:
- Auto-invalidate when the user's state changes (e.g., password change). A login does not invalidate a verification link.
- Are single-use — once the email is verified, the token's HMAC no longer matches.
- Expire after `EMAIL_VERIFICATION_TOKEN_EXPIRE_SECONDS` (default: 24 hours).

### Verify email

```bash
curl -X POST http://localhost:8001/api/v1/auth/verify-email \
  -H "Content-Type: application/json" \
  -d '{"token": "the-token-from-email"}'
```

### Resend verification email

```bash
curl -X POST http://localhost:8001/api/v1/auth/resend-verification \
  -H "Authorization: Bearer eyJ..."
```

Returns 400 if already verified or no email address. Returns 429 if sent within the last 5 minutes (configurable via `EMAIL_COOLDOWN_SECONDS`). Returns 503 `Could not send the verification email. Try again later.` when a direct send raises; with `EMAIL_USE_TASKIQ=True` the request only queues the mail, and a later worker failure is logged and retried.

### Mandatory verification and login

When `EMAIL_VERIFICATION=mandatory`, the login endpoint returns 403:
```json
{"detail": "Email verification required."}
```

For DjangoUser accounts without an email address, the verification gate is bypassed — there's nothing to verify.

---

## Password Reset

The password reset flow allows users to reset their password via email. It works for both user types as long as the user has an email address with an `EmailAddress` record.

### Request a reset

```bash
curl -X POST http://localhost:8001/api/v1/auth/forgot-password \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com"}'
```

Response (200) — always the same, regardless of whether the email exists:
```json
{"message": "If an account with that email exists, a reset link has been sent."}
```

This prevents user enumeration. A 5-minute cooldown between reset emails is enforced silently.

The link goes only to the address the account holds now, and it stops working when that address changes.

### Reset the password

```bash
curl -X POST http://localhost:8001/api/v1/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"token": "the-token-from-email", "new_password": "NewSecure1!xx"}'
```

After a successful reset:
- The new password must meet the same strength requirements as signup.
- All existing sessions are revoked.
- The account's current address is marked verified: the reset link reached that mailbox, which proves it.
- The reset token becomes invalid (the password hash changed, so the HMAC no longer matches).
- Every linked OAuth provider is unlinked. The user links them again from their account; the reset-success page should say so.

Reset tokens expire after `PASSWORD_RESET_TOKEN_EXPIRE_SECONDS` (default: 1 hour).

### Email templates

Both verification and reset emails use Jinja2 templates in `app/templates/email/`:
- `verify_email.html` — verification button/link, project name, expiry notice.
- `reset_password.html` — reset button/link, project name, the username (Django mode, where the login takes it), expiry notice, security warning.

Override the directory via `EMAIL_TEMPLATE_DIR`.

### Frontend integration

The email links point to frontend URLs configured in settings:
- `EMAIL_VERIFICATION_URL` (default: `http://localhost:3000/auth/verify-email`) — token appended as `?token=...`
- `PASSWORD_RESET_URL` (default: `http://localhost:3000/auth/reset-password`) — token appended as `?token=...`

Your frontend should extract the token from the URL and POST it to the corresponding backend endpoint.

With `DEBUG` off, the app logs a warning at startup while either URL (or, with a provider on, an OAuth redirect URL) still points at `localhost`, `127.0.0.1` or the `yourdomain.com` placeholder.

---

## OAuth2 Social Login

OAuth is disabled by default. Enable a provider by setting its credentials:

```bash
# dev.env
OAUTH_GOOGLE_ENABLED=true
OAUTH_GOOGLE_CLIENT_ID=your-google-client-id
OAUTH_GOOGLE_CLIENT_SECRET=your-google-client-secret

OAUTH_GITHUB_ENABLED=true
OAUTH_GITHUB_CLIENT_ID=your-github-client-id
OAUTH_GITHUB_CLIENT_SECRET=your-github-client-secret
```

When disabled, the OAuth endpoints return 404. Existing password auth is completely unaffected.

### How the flow works

1. Frontend sends the browser to `GET /api/v1/auth/oauth/google/authorize` (or `github`): a link or a redirect, not `fetch`.
2. Backend generates a CSRF state token (stored in Redis, 5-minute TTL), sets it in an `oauth_state` cookie (HttpOnly, 5 minutes) that ties the sign-in to this browser, then redirects to the provider's consent screen.
3. After the user approves, the provider redirects to `GET /api/v1/auth/oauth/google/callback` with an authorization code.
4. Backend exchanges the code for an access token, fetches the user's profile (email, name), and either:
   - Finds an existing `OAuthAccount` link → returns that user.
   - Finds an existing account with the same email → redirects with `error=account_exists` and creates nothing: only that account's logged-in user can link the provider ([Account linking](#account-linking)).
   - Redirects with `error=signup_disabled` when `ALLOW_SIGNUP` is false, and creates nothing.
   - Creates a new user with an unusable password + a new `OAuthAccount` record, only when the provider vouches for the address; otherwise redirects with `error=email_not_authoritative`.
5. Backend issues JWT tokens and stores them behind a one-time authorization code in Redis (TTL: `OAUTH_CODE_TTL`, default 60 seconds).
6. Backend redirects to `OAUTH_LOGIN_REDIRECT_URL?code={one-time-code}`. No tokens appear in the URL.
7. Frontend POSTs the code to `POST /api/v1/auth/oauth/token` from the same browser, with credentials included, to receive the access token and refresh cookie.

```js
// Step 7, on the page at OAUTH_LOGIN_REDIRECT_URL
const params = new URLSearchParams(window.location.search);
const error = params.get("error");  // read it first: a refusal has no code
if (error) {
  showOAuthError(error, params.get("provider"));  // see "Callback errors"
} else {
  const resp = await fetch("/api/v1/auth/oauth/token", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: params.get("code") }),
  });
}
```

Response (200):
```json
{"access_token": "eyJ...", "token_type": "bearer", "expires_in": 1800}
```

The sign-in must finish in the browser that started it, so a sign-in link someone else sends cannot sign you in to their account. A callback without the matching cookie redirects with `error=wrong_browser`; a code exchanged without it answers 400 with `Invalid or expired authorization code.` Starting a second sign-in in the same browser replaces the first. As for the refresh cookie, the frontend and the API must be on the same site.

The authorization code is single-use — replaying it returns 400.

### Callback errors

When the callback refuses, or the user cancels at the provider, it creates
nothing and redirects back to the frontend with an error code:
`OAUTH_LOGIN_REDIRECT_URL?error=<code>&provider=<name>`, or
`OAUTH_LINK_REDIRECT_URL?error=<code>&provider=<name>` when the flow was a link.
The code is one of a fixed list; the provider's own error text never reaches the
URL. Read `error` before `code`. The callback refuses an `error` parameter
longer than 64 characters with 422.

| `error` | When |
|---------|------|
| `access_denied` | The user cancelled at the provider. |
| `invalid_state` | The state is missing, unknown, expired, already used, or from another provider. |
| `wrong_browser` | The flow finished in another browser than the one that started it. |
| `no_verified_email` | The provider gave no verified email address. |
| `account_exists` | An account already holds the provider's email address. Log in to it, then link this provider from your account. |
| `signup_disabled` | Registration is closed (`ALLOW_SIGNUP=false`). An account that already exists still signs in with its linked provider. |
| `email_not_authoritative` | Google cannot confirm who owns this email address. Sign up with a password instead. |
| `account_inactive` | The account is deactivated. |
| `verify_email_first` | A link: the user's email address is not verified. |
| `identity_linked_elsewhere` | A link: that provider identity is linked to another account. |
| `provider_already_linked` | The user already has another identity on that provider (a link, or a login that would add a second identity). |
| `oauth_failed` | Anything else: the provider refused, or the code exchange or profile fetch failed. |

### Account linking

A social login joins an existing account only when both sides prove the
address: the provider is authoritative for it (`@gmail.com`, a Google
Workspace account with `hd`, or a GitHub address marked verified), the
provider reports it verified, and the account already has that exact address
marked verified. Then the provider identity is linked and the user is signed
in. In every other case the callback creates nothing and refuses the join;
the user logs in and links the provider manually. An unverified provider
address answers `no_verified_email`, an inactive account `account_inactive`,
and a second identity on the provider `provider_already_linked`; everything
else answers `account_exists`.

`OAUTH_AUTO_LINK_VERIFIED_EMAIL` (default `true`) turns the automatic join
off. It needs a verified address on the account, so a project with
`EMAIL_VERIFICATION="none"` never auto-links. The manual setting
`OAUTH_LINK_REQUIRE_VERIFIED_EMAIL` does not loosen the automatic rule.

A logged-in user links a provider themselves, for example from a settings page:

1. The frontend calls `POST /api/v1/auth/oauth/google/link` (or `github`) from the browser, with the access token, with credentials included, and with the user's password in the body: `{"password": "..."}`. A stolen access token alone then cannot link a provider. A user who signed up with a provider has no password and sends no body. It answers `{"authorization_url": "..."}` and sets a cookie, valid 5 minutes, that ties the link to this browser. Starting a second link in the same browser replaces the first. The user's own email address must be verified, unless the project sets `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false`: otherwise it answers 400 with `Verify your email address before linking a provider.` and sets no cookie. With `EMAIL_VERIFICATION="none"` (the default) signup sends no verification email, so offer `POST /api/v1/auth/resend-verification` on the linking page; a completed password reset also verifies the address. A project that cannot send email leaves its password users unable to link, unless it turns the rule off.
2. The frontend sends the browser to `authorization_url`.
3. After the user approves, the provider redirects to the usual callback. The backend links the provider identity to the user who started, even when the provider's email address differs from the account's, and redirects to `OAUTH_LINK_REDIRECT_URL?provider=google`. It issues no tokens: the user is already logged in.
4. From then on, signing in with that provider logs in to this account.

```js
const resp = await fetch("/api/v1/auth/oauth/google/link", {
  method: "POST",
  credentials: "include",
  headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
  body: JSON.stringify({ password }),  // leave out the body for users without a password
});
window.location.href = (await resp.json()).authorization_url;
```

The `POST` answers 400 and sets no cookie when the password is missing (`Enter your password to link a provider.`) or wrong (`Password is incorrect.`). It shares the `/change-password` rate limit (`AUTH_RATE_LIMIT_CHANGE_PASSWORD`).

The callback links nothing and redirects to `OAUTH_LINK_REDIRECT_URL?error=<code>&provider=<name>` when:

- The user's address is not verified: `verify_email_first`. Without this, someone who signed up with another person's address could link their own provider to that account.
- The provider returns no email address (GitHub: no verified one): `no_verified_email`.
- The link is finished in another browser than the one that started it: `wrong_browser`. This stops a link URL sent to someone else from attaching their provider account to the sender's user.
- That provider identity is already linked to another account: `identity_linked_elsewhere`.
- The user already has another identity on that provider: `provider_already_linked`.

A cancel at the provider comes back the same way, with `access_denied`. Linking the same identity again changes nothing.

The browser has to keep the cookie the API sets on the `POST`. As for the refresh cookie, the frontend and the API must be on the same site (`app.example.com` and `api.example.com` work). When they are on different origins, set `CORS_ALLOW_CREDENTIALS=true` and list the frontend's origin in `CORS_ALLOW_ORIGINS`.

A social login creates a new account only when the provider vouches for the address. Google does for a Gmail address and for a Google Workspace account, which Google marks with `hd`. GitHub does for any address in its list of verified emails. Otherwise the callback redirects with `error=email_not_authoritative`. A Google login whose email Google reports as unverified is refused with `error=no_verified_email`. A provider identity that is already linked signs in as before, whatever the state of its address, until a password reset unlinks it.

A user can link several providers, one identity per provider. Each link is an `OAuthAccount` row (table: `auth_o_auth_account`). `GET /api/v1/auth/oauth/links` lists the logged-in user's links, so a settings page can offer Link or Unlink per provider:

```json
[{"provider": "google", "provider_email": "jane@gmail.com", "created_at": "2026-12-08T15:40:00Z"}]
```

### Setting a password for OAuth-only users

Users who signed up via OAuth have no password. They can set one to enable password-based login:

```bash
curl -X POST http://localhost:8001/api/v1/auth/set-password \
  -H "Authorization: Bearer eyJ..." \
  -H "Content-Type: application/json" \
  -d '{"new_password": "MyNewPass1!"}'
```

Controlled by `OAUTH_ALLOW_SET_PASSWORD` (default: `true`). Users who already have a password get a 400 — they should use `/change-password` instead.

### Unlinking a provider

```bash
curl -X DELETE http://localhost:8001/api/v1/auth/oauth/google/link \
  -H "Authorization: Bearer eyJ..."
```

Users cannot unlink their only authentication method. If an OAuth-only user with a single provider tries to unlink, they get a 400. They must either set a password or link another provider first.

### Username generation (Django mode)

In `django` mode, OAuth users need a username. The system builds one from the email prefix (`alice` from `alice@example.com`), keeps only letters, digits, dots, hyphens and underscores, and always appends an underscore plus 8 random hex characters: `alice_3f9a1c2b`. It tries a new suffix if that name is taken.

---

## Protecting Your Own Routes

Use the `get_current_user` dependency to require authentication on any endpoint:

```python
from auth.utils.auth_backend import get_current_user
from auth.models import User

@router.get("/my-endpoint")
async def my_endpoint(user: User = Depends(get_current_user)):
    return {"message": f"Hello, {user.id}"}
```

`get_current_user` validates the access token, checks the blacklist, and returns the active `User` instance. It raises 401 if the token is invalid, expired, blacklisted, or the user is inactive.

If you only need the token data (e.g., `user_id`, `jti`) without hitting the database, use `validate_access_token` instead:

```python
from auth.utils.auth_backend import validate_access_token
from auth.schemas import TokenData

@router.get("/lightweight")
async def lightweight(token_data: TokenData = Depends(validate_access_token)):
    return {"user_id": token_data.sub}
```

---

## Token Lifecycle

The auth module uses a two-token system:

1. **Access token** — Short-lived JWT (default: 30 minutes). Sent in the `Authorization: Bearer` header. Stateless validation with Redis-backed blacklisting for revocation.

2. **Refresh token** — Longer-lived JWT (default: 7 days). Stored in an HTTP-only, secure cookie. Backed by a database record (`RefreshToken` model) for rotation and replay detection.

### Token rotation flow

```
Login
  → Access token (JWT) returned in response body
  → Refresh token (JWT) set as HTTP-only cookie
  → RefreshToken record created in DB

Refresh
  → Old refresh token marked as "used" in DB
  → New refresh token created, linked to old via replaced_by_key
  → New access token returned
  → New refresh cookie set

Logout
  → Access token blacklisted in Redis (TTL = remaining lifetime)
  → Refresh token revoked in DB
```

### Replay detection

If a refresh token is reused after it has already been rotated:
- Within the grace period (default: 5 seconds) — the previously issued replacement is returned. This handles concurrent requests from the same client.
- Outside the grace period — all sessions for the user are revoked. This indicates the token was likely stolen.

Setting `REFRESH_TOKEN_REUSE_GRACE_SECONDS` to `0` turns the grace period off: any second use of a refresh token then counts as a replay, so a retry or two tabs refreshing at the same moment can log the user out on every device.

If Redis is down at the moment of the replay, the refresh tokens are still revoked, but the access tokens cannot be blacklisted: the client gets a 500, the failure is logged as an error, and access tokens already issued stay valid until they expire, up to `ACCESS_TOKEN_EXPIRE_MINUTES` (30 minutes by default). While Redis stays down, `FALLBACK_IS_BLACKLISTED` decides whether access tokens are accepted at all.

---

## Password Requirements

Passwords are validated against `PASSWORD_VALIDATION_REGEX`. The default requires:
- 8 to 100 characters
- At least one lowercase letter, one uppercase letter, one digit, and one special character
- Only printable ASCII characters (space through tilde)

Override the regex in settings:
```bash
# dev.env — example: minimum 12 chars, no special char requirement
PASSWORD_VALIDATION_REGEX='^.{12,100}$'
```

Passwords are hashed with PBKDF2-SHA256 (1,200,000 iterations), compatible with Django's password hashing format. Passwords are automatically rehashed on login if the iteration count has increased since the hash was stored.

---

## Security Features

**Brute-force protection** — After `ACCOUNT_LOGIN_MAX_ATTEMPTS` (default: 5) failed login attempts, the account is locked for `ACCOUNT_LOGIN_LOCKOUT_SECONDS` (default: 300). Tracked per-username in Redis. Set `ACCOUNT_LOGIN_MAX_ATTEMPTS=0` to disable. If Redis is unavailable, `ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN` (default: `true`) determines whether login is allowed or blocked. Anyone who knows a login name can lock that account: see the trade-off in [Security → Brute-Force Protection](security.md#brute-force-protection).

**Token blacklisting** — Redis-backed. Single-device logout blacklists the specific access token JTI. All-device logout sets a `min_iat` timestamp — any access token issued before that time is rejected. If Redis is unavailable, `FALLBACK_IS_BLACKLISTED` (default: `true`) treats tokens as blacklisted (fail-secure).

**Rate limiting** — All auth endpoints are rate-limited via SlowAPI with Redis storage. Limits are per IP address. See the configuration table below for defaults.

**Refresh cookie security** — The refresh token cookie is:
- `HttpOnly` — not accessible to JavaScript
- `Secure` — sent only over HTTPS (unless `DEBUG=true`)
- `SameSite=lax` — mitigates CSRF
- Path-scoped to `{APP_PREFIX}/auth` — not sent to other endpoints

**CSRF protection** — Opt-in double-submit cookie pattern. Because all authenticated endpoints use Bearer tokens (immune to CSRF), CSRF is not enforced globally. Endpoints authenticating via cookies can opt in with `Depends(csrf_protect)`. See [Security](security.md) for details.

**Cross-site login requests** — `/token` and `/admin/login/` refuse a browser request marked `Sec-Fetch-Site: cross-site` with 403, unless its `Origin` is listed in `CORS_ALLOW_ORIGINS` (`"*"` exempts nobody). See [Security](security.md#cross-site-login-requests).

**Expired token cleanup** — Stale `RefreshToken` records are cleaned up opportunistically during authentication. A per-worker cooldown (30 seconds) and a Redis-backed global lock (default: 3600 seconds) prevent excessive cleanup runs. No cron job needed.

---

## Extending the User Model

Add fields to `AbstractDjangoUser` or `AbstractEmailUser` in `auth/models.py`, then generate a migration:

```bash
cd app
python manage.py makemigrations "add custom user fields"
python manage.py migrate
```

To add relationships from other apps to the User model:

```python
from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from djast.db.models import Model
from auth.models import User

class Post(Model):
    author_id: Mapped[int] = mapped_column(ForeignKey("auth_user.id"))
    author: Mapped[User] = relationship()
```

The table name is always `auth_user` regardless of model type.

---

## Testing

Auth tests live in `app/auth/tests/`. Use the shared `auth_client` fixture — it
gives you an app, an HTTP client and a session, and manages the schema. See
[Testing](testing.md) for the full fixture reference, and note that
`AUTH_USER_MODEL_TYPE` is fixed per pytest process: the suite runs once per mode.

```python
from auth.tests.helpers import signup_and_login


async def test_protected_endpoint(auth_client):
    client, mode, _db = auth_client

    # Builds the right signup/login payload for whichever mode is active.
    _user_id, token = await signup_and_login(client, mode)

    resp = await client.get(
        "/api/v1/auth/users/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
```

See `app/auth/tests/test_views.py` for comprehensive examples.

---

## Configuration Reference

All settings are in `app/djast/settings.py` and can be overridden via environment variables.

| Setting | Default | Description |
|---------|---------|-------------|
| `AUTH_USER_MODEL_TYPE` | `"django"` | User model type: `"django"` or `"email"` |
| `SECRET_KEY` | — | JWT signing key (set in environment) |
| `JWT_ALGORITHM` | `"HS256"` | JWT signing algorithm |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | Access token lifetime in minutes |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token lifetime in days |
| `REFRESH_TOKEN_REUSE_GRACE_SECONDS` | `5` | Grace period for concurrent refresh requests. `0` turns it off: any second use of a refresh token revokes every session |
| `ALLOW_SIGNUP` | `true` | Enable/disable public registration |
| `PASSWORD_HASHER` | `"pbkdf2_sha256"` | Password hashing algorithm |
| `PASSWORD_VALIDATION_REGEX` | *(see above)* | Regex for password strength validation |
| `ACCOUNT_LOGIN_MAX_ATTEMPTS` | `5` | Failed logins before lockout (0 = disabled) |
| `ACCOUNT_LOGIN_LOCKOUT_SECONDS` | `300` | Lockout duration in seconds |
| `ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN` | `true` | Allow login when Redis lockout check fails |
| `FALLBACK_IS_BLACKLISTED` | `true` | Treat tokens as blacklisted when Redis is down |
| `CSRF_COOKIE_NAME` | `"csrf_token"` | Name of the CSRF cookie |
| `CSRF_HEADER_NAME` | `"X-CSRF-Token"` | Header name for CSRF token |
| `CSRF_TOKEN_LENGTH` | `32` | Length of generated CSRF tokens |
| `OAUTH_GOOGLE_ENABLED` | `false` | Enable Google OAuth login |
| `OAUTH_GOOGLE_CLIENT_ID` | `""` | Google OAuth client ID |
| `OAUTH_GOOGLE_CLIENT_SECRET` | `""` | Google OAuth client secret |
| `OAUTH_GITHUB_ENABLED` | `false` | Enable GitHub OAuth login |
| `OAUTH_GITHUB_CLIENT_ID` | `""` | GitHub OAuth client ID |
| `OAUTH_GITHUB_CLIENT_SECRET` | `""` | GitHub OAuth client secret |
| `OAUTH_LOGIN_REDIRECT_URL` | `"http://localhost:3000/auth/callback"` | Frontend redirect after OAuth callback; gets `?code=<one-time-code>`, or `?error=<code>&provider=<name>` |
| `OAUTH_LINK_REDIRECT_URL` | `"http://localhost:3000/settings/accounts"` | Frontend redirect after a logged-in user links a provider; gets `?provider=<name>`, or `?error=<code>&provider=<name>` |
| `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL` | `true` | Linking a provider needs a verified address. Turn off only when users cannot sign up with an address they do not own ([security](security.md)) |
| `OAUTH_AUTO_LINK_VERIFIED_EMAIL` | `true` | Join an existing account on a social login when both addresses are verified. Off requires the logged-in link flow. Never loosened by `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL` |
| `OAUTH_ALLOW_SET_PASSWORD` | `true` | Allow OAuth-only users to set a password |
| `OAUTH_CODE_TTL` | `60` | One-time OAuth code TTL in seconds |
| `EMAIL_VERIFICATION` | `"none"` | Verification mode: `"mandatory"`, `"optional"`, `"none"` |
| `EMAIL_VERIFICATION_TOKEN_EXPIRE_SECONDS` | `86400` | Verification token lifetime (default: 24h) |
| `PASSWORD_RESET_TOKEN_EXPIRE_SECONDS` | `3600` | Reset token lifetime (default: 1h) |
| `EMAIL_COOLDOWN_SECONDS` | `300` | Min time between verification/reset emails |
| `EMAIL_VERIFICATION_URL` | `"http://localhost:3000/auth/verify-email"` | Frontend URL for verification links |
| `PASSWORD_RESET_URL` | `"http://localhost:3000/auth/reset-password"` | Frontend URL for reset links |

### Rate limits

| Setting | Default |
|---------|---------|
| `AUTH_RATE_LIMIT_SIGNUP` | `"5/minute"` |
| `AUTH_RATE_LIMIT_LOGIN` | `"5/minute"` |
| `AUTH_RATE_LIMIT_REFRESH` | `"20/minute"` |
| `AUTH_RATE_LIMIT_CHANGE_PASSWORD` | `"3/minute"` |
| `AUTH_RATE_LIMIT_REVOKE` | `"20/minute"` |
| `AUTH_RATE_LIMIT_USER_ME` | `"100/minute"` |
| `AUTH_RATE_LIMIT_OAUTH` | `"10/minute"` |
| `AUTH_RATE_LIMIT_VERIFY_EMAIL` | `"5/minute"` |
| `AUTH_RATE_LIMIT_RESEND_VERIFICATION` | `"3/minute"` |
| `AUTH_RATE_LIMIT_PASSWORD_RESET_REQUEST` | `"3/minute"` |
| `AUTH_RATE_LIMIT_PASSWORD_RESET_CONFIRM` | `"5/minute"` |
