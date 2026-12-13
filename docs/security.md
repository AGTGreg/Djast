# Security

This document covers Djast's security architecture, the differences between development and production modes, and best practices for deployment.

**Files:** `app/djast/settings.py`, `app/djast/utils/csrf.py`, `app/auth/utils/auth_backend.py`, `app/auth/utils/hashers.py`, `app/main.py`

---

## Development vs Production Mode

Security behavior is controlled by the `DEBUG` setting. Set `DEBUG=false` in production — this single flag tightens multiple layers at once.

| Behavior | `DEBUG=true` (development) | `DEBUG=false` (production) |
|----------|---------------------------|----------------------------|
| Cookie `Secure` flag | Off (works over HTTP) | On (HTTPS only) |
| CORS origins | Localhost variants auto-populated | Empty list (must be configured explicitly) |
| CORS credentials | Allowed | Disabled (unless explicitly enabled) |
| SQL echo to stdout | Off unless `DB_ECHO=1` | Off unless `DB_ECHO=1` |
| Bound values in SQLAlchemy's database error messages and echo | Shown | Left out (`hide_parameters`) |
| CSRF cookie (if used) | Sent over HTTP | Sent only over HTTPS |

### What you must configure for production

```bash
# Required — security-critical
DEBUG=false
SECRET_KEY="<generate a unique 50+ char random string>"

# Required — set to your actual frontend domain(s)
CORS_ALLOW_ORIGINS='["https://yourdomain.com"]'

# Required — switch from SQLite to PostgreSQL
DB_ENGINE=postgresql
DB_HOST=your-db-host
DB_PORT=5432
DB_NAME=your_db
DB_USER=your_user
DB_PASSWORD=your_password

# Required if using OAuth
OAUTH_LOGIN_REDIRECT_URL=https://yourdomain.com/auth/callback
OAUTH_LINK_REDIRECT_URL=https://yourdomain.com/settings/accounts
```

Generate a strong `SECRET_KEY`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(64))"
```

### The app refuses to start on a template secret

`SECRET_KEY` and `DB_PASSWORD` have known values that ship with the template —
the default in `djast/settings.py`, the `CHANGE-ME-...` placeholders in
`prod.env.example`, and the `GENERATE_ME` markers in `dev.env` before Copier
rewrites them. All of them are public by construction.

Djast rejects them at startup:

```
ValueError: SECRET_KEY is still a value that ships with the Djast template,
so it is public. Set a unique SECRET_KEY before starting.
Generate one with: python -c "import secrets; print(secrets.token_urlsafe(64))"
```

Two things about this check are deliberate:

- **It looks at the value, not at whether the variable was set.** A deployment
  that re-set `SECRET_KEY` to this exact string is equally compromised.
- **It is not gated on `DEBUG`.** `DEBUG` defaults to `true`, so a container
  started without an env file would skip a `DEBUG`-gated check — which is
  precisely the case worth catching.

`copier copy` generates a unique `SECRET_KEY` and `DB_PASSWORD` into `dev.env`
for you. **`prod.env` is yours to fill in** — it is created by hand from
`prod.env.example` and nothing generates its secrets. See
[Production Deployment](production-deployment.md).

---

## Authentication Security

Djast uses a two-token JWT system with multiple defense layers.

### Access tokens (short-lived, stateless)

- Algorithm: HMAC-SHA256 (`HS256`)
- Default lifetime: 30 minutes
- Sent in the `Authorization: Bearer` header
- Blacklist-checked on every request via Redis
- Contains: user ID (`sub`), token type, expiry, unique JTI (ULID), issued-at timestamp

### Refresh tokens (long-lived, stateful)

- Default lifetime: 7 days
- Stored in an HTTP-only, `Secure`, `SameSite=lax` cookie
- Path-scoped to `{APP_PREFIX}/auth` (not sent on other endpoints)
- Backed by database records for rotation tracking and replay detection
- **Single-use with rotation**: Each refresh produces a new token; the old one is marked as consumed

### Token blacklisting (Redis-backed)

- Single-device logout: Blacklists the specific access token JTI
- All-device logout: Sets a `min_iat` timestamp — all tokens issued before this time are rejected
- TTL includes a 10-second buffer for clock skew between servers
- If Redis is unavailable, `FALLBACK_IS_BLACKLISTED` (default: `true`) determines behavior:
  - `true` (fail-closed): Tokens are treated as blacklisted, users must re-authenticate
  - `false` (fail-open): Tokens are assumed valid, prioritizing availability

### Replay detection

- If a refresh token is reused after rotation:
  - Within the grace period (default: 5 seconds): The same replacement token is returned (handles concurrent requests)
  - Outside the grace period: All sessions for the user are revoked immediately (stolen token assumed)
  - Setting `REFRESH_TOKEN_REUSE_GRACE_SECONDS` to `0` turns the grace period off: any second use of a refresh token then counts as a replay, so a retry or two tabs refreshing at the same moment can log the user out on every device.
  - If Redis is down at the moment of the replay, the refresh tokens are still revoked, but the access tokens cannot be blacklisted: the client gets a 500, the failure is logged as an error, and access tokens already issued stay valid until they expire, up to `ACCESS_TOKEN_EXPIRE_MINUTES` (30 minutes by default). While Redis stays down, `FALLBACK_IS_BLACKLISTED` decides whether access tokens are accepted at all.
- Tokens track `used_at`, `revoked_at`, and `replaced_by_key` for full audit trails

---

## Password Security

**Hashing**: PBKDF2-HMAC-SHA256 with 1,200,000 iterations. Salt is 128-bit minimum entropy. Format: `pbkdf2_sha256$<iterations>$<salt>$<hash>`. Compatible with Django's password hashing.

**Async execution**: Password hashing runs in a thread pool (`asyncio.to_thread`) to avoid blocking the event loop.

**Auto-rehashing**: On login, if a password was hashed with fewer iterations than the current setting, it is transparently rehashed with the current iteration count.

**Strength validation**: Passwords are validated against `PASSWORD_VALIDATION_REGEX` before hashing. The default requires:
- 8 to 100 characters
- At least one lowercase letter, one uppercase letter, one digit, and one special character
- Only printable ASCII characters (space through tilde)

Override the regex to customize:

```bash
# Example: minimum 12 chars, no special char requirement
PASSWORD_VALIDATION_REGEX='^[\x20-\x7E]{12,100}$'
```

**Input length defense**: Passwords longer than 100 characters are rejected at the schema boundary before hashing. This prevents denial-of-service via extremely long passwords that would be expensive to hash. A login name longer than its column (150 characters for usernames, 254 for emails) is refused with 401 before any lookup.

**Unusable passwords**: Users created via OAuth have a password value prefixed with `!` followed by 40 random characters. This value never matches any hash, so these users cannot log in with a password until they explicitly set one via `/auth/set-password`.

---

## CSRF Protection

Djast provides **opt-in** double-submit cookie CSRF protection. Because all authenticated endpoints use Bearer tokens (which the browser never auto-attaches), CSRF is not enforced globally. Endpoints that authenticate via cookies can opt in by adding `csrf_protect` as a FastAPI dependency.

### How it works

1. Endpoints that declare the `csrf_protect` dependency check that the `X-CSRF-Token` header matches the `csrf_token` cookie value.
2. Comparison uses `secrets.compare_digest()` (constant-time) to prevent timing attacks.
3. Mismatched or missing tokens return 403.

No built-in endpoint uses `csrf_protect`: they authenticate via Bearer tokens, which are immune to CSRF. The CSRF utilities are available for developers who add cookie-authenticated endpoints to their apps. The two login endpoints use `reject_cross_site` instead ([Cross-site login requests](#cross-site-login-requests)).

### Cross-site login requests

`POST /auth/token` and `POST /admin/login/` declare the `reject_cross_site` dependency (in `djast/utils/csrf.py`). It answers 403 `Cross-site request refused.` to a browser request marked `Sec-Fetch-Site: cross-site`, unless its `Origin` is listed in `CORS_ALLOW_ORIGINS`.

- A frontend on another site that posts to a login endpoint lists its exact origin in `CORS_ALLOW_ORIGINS`. A `"*"` in that list exempts nobody.
- Requests without the header (curl, mobile apps), same-origin, same-site (`app.example.com` calling `api.example.com`) and `none` pass.
- Browsers that send no Fetch Metadata (Safari before 16.4, Firefox before 90, Chrome before 76) are not checked.
- `POST /auth/refresh` does not need it: its cookie is `SameSite=Lax`, which browsers leave off cross-site POSTs.

### Why opt-in, not opt-out?

Djast is an API framework. Bearer token authentication is immune to CSRF because the browser never auto-attaches the `Authorization` header. Global CSRF enforcement (like Django's `CsrfViewMiddleware`) is designed for session-cookie-based auth and would break API endpoints or require every endpoint to be exempted. The opt-in pattern means new endpoints work correctly by default.

### Protecting an endpoint

Add `csrf_protect` as a dependency, and set the CSRF cookie when issuing credentials:

```python
from fastapi import Depends, Request, Response
from djast.utils.csrf import csrf_protect, generate_csrf_token, set_csrf_cookie

# Set CSRF cookie when issuing credentials
@router.post("/my-login")
async def my_login(response: Response):
    # ... authenticate user ...
    set_csrf_cookie(response, generate_csrf_token())
    return {"token": "..."}

# Require CSRF on protected endpoint
@router.post("/my-endpoint", dependencies=[Depends(csrf_protect)])
async def my_endpoint(request: Request):
    ...
```

### Frontend integration

Read the `csrf_token` cookie and include it as the `X-CSRF-Token` header on CSRF-protected requests:

```javascript
const csrfToken = document.cookie
  .split('; ')
  .find(row => row.startsWith('csrf_token='))
  ?.split('=')[1];

fetch('/api/v1/my-endpoint', {
  method: 'POST',
  credentials: 'include',
  headers: {
    'X-CSRF-Token': csrfToken,
  },
});
```

---

## Brute-Force Protection

Failed login attempts are tracked per-account in Redis. After `ACCOUNT_LOGIN_MAX_ATTEMPTS` (default: 5) failures, the account is locked for `ACCOUNT_LOGIN_LOCKOUT_SECONDS` (default: 300 seconds).

- Tracking key: `login_attempts:{username}` (case-insensitive)
- Counter auto-expires after the lockout period
- Cleared on successful login
- Set `ACCOUNT_LOGIN_MAX_ATTEMPTS=0` to disable entirely

**The trade-off.** The count is kept per login name (the address in email mode), not per client. Anyone who knows a login name can lock that account, and keep it locked by repeating the failures every `ACCOUNT_LOGIN_LOCKOUT_SECONDS`. Admin accounts are included, because `/admin/login/` shares the counter. While an account is locked, the correct password is refused too (429). A lower `ACCOUNT_LOGIN_MAX_ATTEMPTS` slows guessing but makes lockouts easier; `0` turns the lockout off, and the rate limits still apply.

### Redis failure behavior

`ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN` controls what happens when Redis is unavailable:
- `true` (default): Login proceeds normally. Prioritizes availability — brute-force protection is temporarily disabled.
- `false`: Login is blocked with a 429 response. Prioritizes security.

```bash
# High-availability (e-commerce, SaaS):
ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN=true

# High-security (banking, healthcare):
ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN=false
```

---

## Timing Attack Mitigation

Authentication is designed to prevent user enumeration via timing differences:

- **User not found**: A dummy password hash is still verified, making the response time indistinguishable from a valid user with a wrong password.
- **Inactive user**: The same code path as an incorrect password — no database write difference (no `last_login` update) to leak status.
- **Credentials response**: All authentication failures return the same generic 401 response: `"Invalid credentials."` — no distinction between wrong username, wrong password, or inactive account.

---

## Rate Limiting

All auth endpoints are rate-limited via SlowAPI with Redis storage. Limits are per IP: the address nginx sees ([Proxy Headers](production-deployment.md#proxy-headers)).

| Endpoint | Default limit |
|----------|--------------|
| Signup | 5/minute |
| Login | 5/minute |
| Refresh | 20/minute |
| Change password | 3/minute |
| Logout / Revoke | 20/minute |
| User info (`/users/me`, `/oauth/links`) | 100/minute |
| OAuth endpoints | 10/minute |

Adjust limits in settings based on your traffic patterns. Rate limiting uses a separate Redis database (`RATE_LIMIT_REDIS_URL`, default: `redis://redis:6379/2`) to isolate it from session/token storage.

If that Redis is unreachable, the limiter counts in each process's memory instead and logs a warning; it checks Redis again from time to time and switches back once it answers (`RATE_LIMIT_MEMORY_FALLBACK`, default: on). While it counts in memory, each worker process counts on its own, so with two workers a client can make up to twice the limit. Set `RATE_LIMIT_MEMORY_FALLBACK=0` to answer 500 instead while Redis is down.

The same holds for a Redis that accepts connections but stops answering: the limiter gives up on it after 0.5 seconds and counts in memory. slowapi's Redis client is synchronous, so for those 0.5 seconds a stalled Redis blocks the process. The token blacklist, login lockout, OAuth state and the readiness check give up after 1 second. To change a timeout, add `?socket_timeout=<seconds>&socket_connect_timeout=<seconds>` to `RATE_LIMIT_REDIS_URL` or `REDIS_URL`; the URL wins over the code.

slowapi's log messages reach stderr even when the project configures no logging. Besides the fallback warning, that is one warning per rejected request, with the client's IP (`ratelimit 5 per 1 minute (203.0.113.7) exceeded at endpoint: /api/v1/auth/token`), the same address the server's access log already records. To drop those lines, add a `logging.Filter` to the `slowapi` logger.

---

## CORS Configuration

CORS is configured in `settings.py` and applied as middleware in `main.py`.

| Setting | Dev default | Prod default | Notes |
|---------|-----------|-------------|-------|
| `CORS_ALLOW_ORIGINS` | `["http://localhost:3000", "http://localhost:5173", ...]` | `[]` (empty) | Must be explicitly configured for production |
| `CORS_ALLOW_CREDENTIALS` | `true` | `false` | Enable only if your frontend needs cookies |
| `CORS_ALLOW_METHODS` | All standard methods | Same | |
| `CORS_ALLOW_HEADERS` | `Authorization`, `Content-Type`, `Accept`, `Origin`, `X-CSRF-Token` | Same | `X-CSRF-Token` is required for CSRF |

In development, if `CORS_ALLOW_ORIGINS` is not set and `DEBUG=true`, common localhost origins are automatically added. In production, you must set origins explicitly — an empty list blocks all cross-origin requests.

Djast validates that `CORS_ALLOW_ORIGINS=["*"]` cannot be combined with `CORS_ALLOW_CREDENTIALS=true` (this is insecure and browsers reject it).

---

## OAuth Security

OAuth providers (Google, GitHub) are disabled by default. Each provider requires explicit opt-in via settings.

**State token CSRF protection**: Every authorization request generates a 32-byte cryptographic state token, stored in Redis with a 5-minute TTL. The callback validates and consumes this token (single-use) to prevent CSRF and replay attacks.

**Authorization code exchange**: After the OAuth callback, tokens are not placed in the redirect URL. Instead:
1. Tokens are stored behind a one-time authorization code in Redis (TTL: `OAUTH_CODE_TTL`, default 60 seconds)
2. The redirect URL contains only the code: `?code={one-time-code}`
3. The frontend exchanges the code via `POST /auth/oauth/token`
4. The code is deleted from Redis after use (single-use)

This prevents token leakage via browser history, referrer headers, or server logs.

**Bound to the browser**: The authorize redirect (or the link start) sets the state in an `oauth_state` cookie (HttpOnly, SameSite=Lax). The callback and the code exchange refuse a browser whose cookie does not match, so a sign-in or link URL sent to someone else cannot sign them in to the sender's account or attach their provider account to the sender's user. A refused callback redirects to the frontend with a fixed error code (`?error=<code>&provider=<name>`), never the provider's error text: [Callback errors](auth.md#callback-errors).

**Automatic linking when both sides verify**: A social login joins an existing account only when the provider is authoritative for the address (Google: a Gmail address or a Workspace account with `hd`; GitHub: a verified address), the provider reports it verified, the account has that exact address marked verified, the account is active, and it has no other identity on that provider. Then the provider identity is linked and the user is signed in. Every other case creates nothing and keeps the manual fallback; the refusal code is `account_exists` unless a specific condition names another (`no_verified_email`, `account_inactive`, `provider_already_linked`). `OAUTH_AUTO_LINK_VERIFIED_EMAIL` (default `true`) turns the automatic join off; it never bypasses the local verification, even when `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL=false`. This closes the pre-hijacking route: an attacker who pre-registers the address cannot verify it (OIDC Core §5.7; Sudhodanan & Paverd, USENIX Security 2022). Residual risks are address reassignment, a shared mailbox, and an app that adds 2FA without deciding whether a provider login bypasses it. A completed password reset verifies the address and removes every linked OAuth provider; the user links them again. Details: [Account linking](auth.md#account-linking).

---

## Database Security

- All queries use SQLAlchemy ORM with parameterized statements (prevents SQL injection)
- Session lifecycle is managed by the `get_async_session` dependency (auto-commit on success, auto-rollback on exception)
- Connection pooling for PostgreSQL, with pre-ping health checks: `DB_POOL_SIZE` connections per process (default 20) plus `DB_MAX_OVERFLOW` (default 10). Size them with [Database connections](production-deployment.md#database-connections)
- Database credentials are read from environment variables, never hardcoded

---

## Configuration Reference

All settings are in `app/djast/settings.py`, overridable via environment variables.

| Setting | Default | Description |
|---------|---------|-------------|
| `DEBUG` | `true` | Development mode — controls cookies, CORS, and whether SQLAlchemy shows bound values |
| `DB_ECHO` | `false` | Print every SQL statement to stdout |
| `DB_POOL_SIZE` | `20` | PostgreSQL connections each process keeps open |
| `DB_MAX_OVERFLOW` | `10` | Extra PostgreSQL connections each process may open at peak |
| `SECRET_KEY` | *(template value — rejected at startup)* | JWT signing key. Must be unique and secret; the app refuses to start while it is a template default |
| `CSRF_COOKIE_NAME` | `"csrf_token"` | Name of the CSRF cookie |
| `CSRF_HEADER_NAME` | `"X-CSRF-Token"` | Expected header name for CSRF token |
| `CSRF_TOKEN_LENGTH` | `32` | Byte length of generated CSRF tokens |
| `ACCOUNT_LOGIN_MAX_ATTEMPTS` | `5` | Failed logins before lockout (0 = disabled) |
| `ACCOUNT_LOGIN_LOCKOUT_SECONDS` | `300` | Lockout duration in seconds |
| `ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN` | `true` | Allow login when Redis is unavailable |
| `FALLBACK_IS_BLACKLISTED` | `true` | Treat tokens as blacklisted when Redis is down (fails closed, and logs a warning naming the failure) |
| `PASSWORD_VALIDATION_REGEX` | *(8-100 chars, mixed case, digit, special)* | Password strength regex |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | Access token lifetime |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token lifetime |
| `REFRESH_TOKEN_REUSE_GRACE_SECONDS` | `5` | Grace period for concurrent refresh requests. `0` turns it off: any second use of a refresh token revokes every session |
| `OAUTH_AUTO_LINK_VERIFIED_EMAIL` | `true` | Join an existing account on a social login only when the provider is authoritative for the address, the provider reports it verified, and the account has that address verified |
| `OAUTH_CODE_TTL` | `60` | One-time OAuth authorization code TTL (seconds) |

---

## Production Checklist

Before deploying to production:

- [ ] `DEBUG=false`
- [ ] `SECRET_KEY` is a unique, randomly generated string (50+ characters)
- [ ] `CORS_ALLOW_ORIGINS` is set to your specific frontend domain(s)
- [ ] `EMAIL_VERIFICATION_URL` and `PASSWORD_RESET_URL` point at your frontend's pages (the app logs a startup warning while they point at localhost or `yourdomain.com`)
- [ ] `CORS_ALLOW_CREDENTIALS` is set appropriately (`true` only if frontend sends cookies)
- [ ] Database is PostgreSQL (not SQLite)
- [ ] Redis is running and accessible (required for rate limiting, token blacklist, brute-force protection)
- [ ] HTTPS is configured (required for `Secure` cookies)
- [ ] Behind a CDN or load balancer (Cloudflare's proxy included), nginx `real_ip` is configured ([Proxy Headers](production-deployment.md#proxy-headers)); otherwise every client shares the proxy's addresses for rate limiting
- [ ] `OAUTH_LOGIN_REDIRECT_URL` and `OAUTH_LINK_REDIRECT_URL` point to your production frontend (if using OAuth)
- [ ] `OAUTH_LINK_REQUIRE_VERIFIED_EMAIL` stays `true`, unless users cannot sign up with an address they do not own. Turned off, someone who signs up with another person's address can link their own provider to that account.
- [ ] `OAUTH_AUTO_LINK_VERIFIED_EMAIL` matches your product: on joins a provider login only when both addresses are verified; off requires the logged-in link flow.
- [ ] OAuth client secrets are set via environment variables (never committed to source)
- [ ] Rate limits are adjusted for expected traffic
- [ ] `ACCOUNT_LOGIN_MAX_ATTEMPTS` and `ACCOUNT_LOGIN_LOCKOUT_SECONDS` suit your users: anyone who knows a login name can lock that account
- [ ] `ACCOUNT_LOGIN_LOCKOUT_FAIL_OPEN` matches your availability vs security priority
- [ ] `FALLBACK_IS_BLACKLISTED` matches your availability vs security priority
