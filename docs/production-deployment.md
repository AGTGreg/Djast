# Production Deployment

Djast ships with a production-ready Docker Compose setup: Granian ASGI server, Nginx reverse proxy with SSL, PostgreSQL, Redis, and TaskIQ workers. Everything runs with a single `docker compose up`.

**Files:** `docker-compose.prod.yml`, `prod.env.example`, `nginx/nginx.conf`, `nginx/Dockerfile`, `app/Dockerfile`, `app/djast/health.py`

---

## Architecture

```text
                    Internet
                       |
                  [ Nginx :443 ]
                  SSL termination
                  Static files
                  Security headers
                       |
               [ Granian :8000 ]
               FastAPI application
              /        |        \
    [ PostgreSQL ]  [ Redis ]  [ TaskIQ Workers ]
       Database     Sessions     Background jobs
                    Rate limits
                    Task broker
```

| Service | Role | Image |
|---------|------|-------|
| **nginx** | Reverse proxy, SSL, static/media files | `nginx:1.30-alpine` |
| **migrate** | Applies migrations on each deploy, then exits | Built from `app/Dockerfile` |
| **app** | FastAPI via Granian | Built from `app/Dockerfile` |
| **postgres** | Database | `postgres:17-alpine` |
| **redis** | Sessions, rate limiting, task broker, results | `redis:8.0-alpine` |
| **taskiq-worker** | Background task processing | Built from `app/Dockerfile` |
| **taskiq-scheduler** | Cron-scheduled tasks | Built from `app/Dockerfile` |

---

## Quick Start

### 1. Create your environment file

```bash
cp prod.env.example prod.env
```

Edit `prod.env` and fill in:
- `SECRET_KEY` — generate one: `python -c "import secrets; print(secrets.token_urlsafe(64))"`
- `DB_PASSWORD` and `POSTGRES_PASSWORD` — same value, strong password
- `CORS_ALLOW_ORIGINS` — your frontend domain(s)
- Email settings if using SMTP
- `EMAIL_VERIFICATION_URL` and `PASSWORD_RESET_URL` — your frontend's pages; required once the app sends email (forgot-password is always on)

Nothing generates these for you — `copier copy` only fills in `dev.env`. The app
refuses to start while `SECRET_KEY` or `DB_PASSWORD` still holds a value that
ships with the template, so a missed edit fails loudly at boot rather than
running on a public key. See [Security](security.md#the-app-refuses-to-start-on-a-template-secret).

### 2. Add SSL certificates

Place your certificates in the `nginx/ssl/` directory:

```bash
mkdir -p nginx/ssl
cp /path/to/your/cert.pem nginx/ssl/cert.pem
cp /path/to/your/key.pem nginx/ssl/key.pem
```

The Nginx config expects `cert.pem` and `key.pem` at these exact paths. Use certificates from Let's Encrypt (Certbot), Cloudflare Origin, or any other provider. Behind Cloudflare's proxy, also configure nginx `real_ip` ([Proxy Headers](#proxy-headers)).

### 3. Build and start

```bash
docker compose -f docker-compose.prod.yml up --build -d
```

### 4. Migrations run on every deploy

The `migrate` service runs `python manage.py migrate` and exits. `app`,
`taskiq-worker` and `taskiq-scheduler` start only after it exits 0, so the code
never runs against a schema older than the committed migrations. A revision
file you did not commit is not in the image and is not applied.

If a migration fails, `up` exits non-zero and app, worker and scheduler stay
stopped, the old app included: the site is down until the next good deploy.
Read why with `docker compose -f docker-compose.prod.yml logs migrate`, fix the
migration, and deploy again.

Every `up -d` runs `migrate` first, also when nothing changed: it finds nothing
to apply and exits 0.

Make destructive changes in two deploys: first a release whose code no longer
uses the column or table, then the migration that drops it. The previous
release then still works if you have to roll the code back.

To run migrations yourself instead, delete the `migrate` service and the
`migrate:` entries under `depends_on` in `app`, `taskiq-worker` and
`taskiq-scheduler`.

**Commit your migrations.** A production deploy runs `migrate` and never
`makemigrations`, so `migrations/` and `alembic.ini` have to be in the
repository and in the image before the first deploy. Both are tracked by
default in a generated project; if you add them to `.gitignore` or
`.dockerignore`, the image ships without them.

`migrate` exits non-zero, and the deploy stops, when it cannot find them or
when `migrations/versions/` holds no revision file. For example:

```
migrations/ directory not found.
In a container this usually means it was excluded from the image
(check .dockerignore) or never committed (check .gitignore).
In a new project, run `python manage.py makemigrations` first.
```

That exit code is what stops the deploy: a `migrate` that printed a message
and exited 0 would let the app boot against a schema that does not match the
code.

`migrate` does not compare your models with the database. A model change that
never got a migration deploys without an error, and the code then expects a
column or table the database does not have. Check before you commit, in
development:

```bash
docker compose exec app alembic check
```

It prints `No new upgrade operations detected.` when models and migrations
agree, and otherwise exits non-zero and names the missing change: run
`makemigrations` and commit the file. The `migrate` service does not run this
check, because it compares the models with the live database: any difference
made outside migrations would stop every deploy.

### 5. Create an admin user (optional)

```bash
docker compose -f docker-compose.prod.yml exec app python manage.py createsuperuser
```

### 6. Verify

```bash
# Health check (via Nginx)
curl -k https://localhost/health

# Readiness check (database + Redis)
curl -k https://localhost/health/ready
```

---

## Health Checks

Two endpoints are mounted at the root level (outside `/api/v1` and rate limiting):

| Endpoint | Purpose | Checks | Success | Failure |
|----------|---------|--------|---------|---------|
| `GET /health` | Liveness probe | App is responding | 200 `{"status": "ok"}` | N/A (if app is down, no response) |
| `GET /health/ready` | Readiness probe | App + Database + Redis | 200 `{"status": "ok", "database": "ok", "redis": "ok"}` | 503 with per-service status |

Docker Compose uses the liveness endpoint to determine when the app is ready before Nginx starts accepting traffic. The readiness endpoint is available for external monitoring systems.

---

## Services

### Granian (ASGI Server)

The app runs on [Granian](https://github.com/emmett-framework/granian), a Rust-based ASGI server. It was chosen over Uvicorn and Gunicorn for production because:

- **Worker management** — crash recovery, memory-based and lifetime-based recycling, and a kill timeout for hung workers. Djast leaves crash recovery and recycling off; see below to turn them on.
- **WebSocket/SSE performance** — ~1.7x Uvicorn's throughput for WebSocket workloads. Stays stable at high concurrency.
- **Backpressure** — built-in mechanism that stops accepting new connections when the app can't keep up, preventing overload cascades.
- **Low overhead** — ~15MB per worker vs ~20MB for Uvicorn, ~30MB for Gunicorn.

The Dockerfile runs Granian with uvloop and takes the worker count from `GRANIAN_WORKERS` (default 2):

```dockerfile
ENV GRANIAN_WORKERS=2
CMD ["granian", "main:app", "--interface", "asgi", "--host", "0.0.0.0", "--port", "8000", "--loop", "uvloop"]
```

Set `GRANIAN_WORKERS` in `prod.env` (on Dokploy, in the Environment tab); about one worker per CPU core is a good start. Each worker opens its own database pool ([Database connections](#database-connections)) and adds memory, so raise the app's `512M` memory limit in the compose file with it. Any other `GRANIAN_*` variable works the same way, unless the command line sets that flag.

Crash recovery and recycling exist but are off:

- `GRANIAN_RESPAWN_FAILED_WORKERS=1` restarts a worker that exits unexpectedly. Granian 2.8.10 resets its respawn count on every respawn, so a worker that fails at startup (a bad setting, a missing dependency) respawns forever instead of stopping the container.
- `GRANIAN_WORKERS_MAX_RSS` (MiB) and `GRANIAN_WORKERS_LIFETIME` (seconds) recycle a worker past a memory or age limit. Recycling can reset connections still in flight.

#### Testing with Granian locally

The dev `docker-compose.yaml` includes a commented Granian command. Uncomment it to test with the production server; it starts 2 workers, the image's `GRANIAN_WORKERS` default:

```yaml
# command: ["granian", "main:app", "--interface", "asgi", "--host", "0.0.0.0", "--port", "8000", "--reload"]
```

### Nginx

Handles SSL termination, static file serving, reverse proxying, and security headers.

**SSL/TLS:**
- TLS 1.2 and 1.3 with modern cipher suite
- Certificates mounted from `nginx/ssl/` (bind mount, read-only)
- HTTP (port 80) redirects to HTTPS (port 443)

**Static and media files:**
- `/static/` served directly from the shared volume with 30-day cache and `immutable` header
- `/media/` served directly with 7-day cache
- Files never touch the Python app — Nginx serves them from disk
- Both carry the site's security headers (`nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, HSTS)
- `/media/` also sends `Content-Security-Policy: sandbox`: a file opened from it runs no scripts, gets an opaque origin, and cannot be framed ([Uploads](#uploads))

**Proxying:**
- WebSocket support via `Upgrade` header detection
- SSE support via `proxy_buffering off` (events stream immediately)
- `proxy_read_timeout 86400s` for long-lived connections

**Security headers:**
- `Strict-Transport-Security` (HSTS, 1 year)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`

**Gzip compression** is enabled for text, CSS, JSON, and JavaScript. SSE (`text/event-stream`) is not compressed — compression breaks event streaming.

**A site password (HTTP basic auth) in front of the app blocks the admin.**
The admin sends its login token as `Authorization: Bearer …`, the same header
basic auth uses, so nginx refuses every admin API call. If you put the whole
site behind basic auth, turn it off for the admin and the auth endpoints it
calls (paths assume the default `APP_PREFIX`, `/api/v1`):

```nginx
map $uri $site_auth {
    ~^/admin(/|$)                                              off;
    ~^/api/v1/admin/                                           off;
    ~^/api/v1/auth/(refresh|logout|users/me|change-password)/?$  off;
    default                                                    "Restricted";
}
# in the server block:
auth_basic           $site_auth;
auth_basic_user_file /etc/nginx/.htpasswd;
```

#### Uploads

Treat every uploaded file as untrusted.

- Store uploads under `/vol/app/media/` with a name the app chooses and an extension from an allowlist; never reuse the uploader's file name.
- Serve them only through nginx's `/media/` location, which adds the sandbox header. Never mount them in the app in production.
- Show uploaded videos inside an app page, in a `<video>` element. Chrome does not play a video opened at its own `/media/` address: the sandbox gives that page an opaque origin, and Chrome blocks the video request. A type that must display on its own gets its own nginx location without the sandbox, and only for files the app generated itself.

### PostgreSQL

Production database. Credentials are set in `prod.env` — both `DB_*` variables (for the app) and `POSTGRES_*` variables (for the container) must match. Data is persisted in the `postgres_data` named volume.

### Redis

Used for four purposes, each on a separate database:

| DB | Purpose | Setting |
|----|---------|---------|
| 1 | Sessions, token blacklist, brute-force tracking | `REDIS_URL` |
| 2 | Rate limit counters | `RATE_LIMIT_REDIS_URL` |
| 3 | TaskIQ broker (task queue) | `TASKIQ_BROKER_URL` |
| 4 | TaskIQ result backend | `TASKIQ_RESULT_BACKEND_URL` |

Redis runs with append-only persistence, a 256 MB memory cap (`--maxmemory 256mb`) and the `noeviction` policy; data is persisted in the `redis_data` volume.

- At the cap, Redis refuses new writes with an error and deletes no key.
- Every key Djast writes expires on its own, except queued tasks, which leave the queue when a worker takes them.
- A project that stores more raises `--maxmemory` in both production compose files, and the Redis container's memory limit (`512M`) with it.
- A cache that should drop old entries gets its own Redis service with `allkeys-lru`, never this one: here an evicted key is lost auth state or a lost task.

---

## Proxy Headers

Granian does not automatically trust `X-Forwarded-For` / `X-Forwarded-Proto` headers. In production mode (`DEBUG=false`), the app wraps itself with Granian's proxy headers middleware:

```python
# main.py (applied automatically)
from granian.utils.proxies import wrap_asgi_with_proxy_headers
app = wrap_asgi_with_proxy_headers(app, trusted_hosts=settings.PROXY_TRUSTED_HOSTS)
```

The default `PROXY_TRUSTED_HOSTS="*"` works because only nginx reaches port 8000, and nginx forwards the address it sees (`proxy_set_header X-Forwarded-For $remote_addr`), never a value the client sent. If you expose the app port directly, restrict this to your proxy's IP or CIDR.

**Behind a CDN or load balancer**, nginx sees the proxy's address, so every client would share it for rate limiting. Tell nginx which proxy to trust, in the `server` block of `nginx/nginx.conf`:

- Cloudflare's proxy: one `set_real_ip_from <range>;` line for each range listed at https://www.cloudflare.com/ips/, plus `real_ip_header CF-Connecting-IP;`.
- A load balancer: `set_real_ip_from <its address>;` plus `real_ip_header X-Forwarded-For;`.

nginx then sets `$remote_addr` to the client's address and forwards that.

**On Dokploy**, Traefik sits in front of nginx and sets `X-Forwarded-For`, and nginx appends to it. Leave Traefik's `forwardedHeaders` options (`insecure`, `trustedIPs`) unset, so Traefik drops a value the client sent.

---

## Scaling

Scale the app horizontally with Docker Compose replicas:

```bash
docker compose -f docker-compose.prod.yml up --scale app=4 -d
```

Nginx load-balances across all app replicas. nginx re-reads the app's addresses every 10 seconds, so new replicas get traffic and a recreated app is found again. Each replica runs its own Granian workers, so with `GRANIAN_WORKERS=2` and 4 replicas you get 8 total workers.

TaskIQ workers can also be scaled independently:

```bash
docker compose -f docker-compose.prod.yml up --scale taskiq-worker=3 -d
```

### Database connections

Each Granian worker and each TaskIQ worker process keeps its own PostgreSQL connection pool: up to `DB_POOL_SIZE` + `DB_MAX_OVERFLOW` connections. A TaskIQ worker container runs 2 processes unless its command sets `--workers`. The total must stay under PostgreSQL's `max_connections` minus the 3 it holds in reserve (100 - 3 = 97 by default):

```text
(app replicas x GRANIAN_WORKERS + TaskIQ containers x TaskIQ processes)
  x (DB_POOL_SIZE + DB_MAX_OVERFLOW)  <  max_connections - 3
```

`prod.env.example` sets 10 + 10: (2 + 2) x 20 = 80. With `--scale app=4` there are 10 processes (4 x 2 + 2), and 10 x 20 = 200: set `DB_POOL_SIZE=5` and `DB_MAX_OVERFLOW=3` (10 x 8 = 80), or raise `max_connections`. Without the keys in `prod.env`, each process allows 20 + 10.

---

## Resource Limits

Default memory limits per service:

| Service | Memory |
|---------|--------|
| app | 512 MB |
| postgres | 512 MB |
| redis | 512 MB |
| taskiq-worker | 512 MB |
| taskiq-scheduler | 256 MB |
| nginx | 128 MB |

Adjust in `docker-compose.prod.yml` under `deploy.resources.limits`.

---

## Volumes

| Volume | Purpose | Shared with |
|--------|---------|-------------|
| `postgres_data` | PostgreSQL data | postgres only |
| `redis_data` | Redis AOF persistence | redis only |
| `app_static` | Static files (`/vol/app/static/`) | app, nginx (read-only) |
| `app_media` | Uploaded media (`/vol/app/media/`) | app, nginx (read-only) |
| `app_logs` | Application logs (`/vol/app/logs/`) | app, workers |

**Adding a volume that several services mount.** When a new named volume is
mounted by `app`, `taskiq-worker` and `taskiq-scheduler` at once, the first
`docker compose up` can fail with `mkdir …/_data/…: file exists`: the
containers create the volume at the same moment and each copies the image's
folder into it. A second `up` works. To avoid it, let one service create the
volume first (`depends_on` from the others), or run `docker compose up` again.

---

## Environment Reference

See `prod.env.example` for the full list with comments. Key settings:

| Setting | Required | Description |
|---------|----------|-------------|
| `SECRET_KEY` | Yes | JWT signing key (50+ random characters) |
| `DB_PASSWORD` / `POSTGRES_PASSWORD` | Yes | Database password (must match) |
| `CORS_ALLOW_ORIGINS` | Yes | Frontend domain(s) as JSON list |
| `EMAIL_BACKEND` | If sending email | SMTP backend path |
| `EMAIL_HOST` / `EMAIL_HOST_USER` / `EMAIL_HOST_PASSWORD` | If sending email | SMTP credentials |
| `EMAIL_VERIFICATION_URL` / `PASSWORD_RESET_URL` | If sending email | Frontend pages the verification and reset emails link to |
| `PROXY_TRUSTED_HOSTS` | No (default: `"*"`) | Restrict proxy header trust |
| `API_DOCS_ENABLED` | No (default: off) | Serve the interactive API docs at `/docs`, `/redoc` and `/openapi.json`. `dev.env` switches them on; leave them off in production unless the API schema may be public |

For the full security checklist, see [Security: Production Checklist](security.md#production-checklist).

---

## Differences from Development

| Aspect | Development (`docker-compose.yaml`) | Production (`docker-compose.prod.yml`) |
|--------|--------------------------------------|----------------------------------------|
| ASGI server | `fastapi dev` (Uvicorn with hot-reload) | Granian (`GRANIAN_WORKERS`, default 2; uvloop) |
| Database | PostgreSQL (same engine as production) | PostgreSQL |
| Code delivery | Volume mount (`./app:/app`) | Baked into Docker image (`COPY`) |
| Reverse proxy | None (direct access on port 8001) | Nginx with SSL |
| Static files | Served by FastAPI | Served by Nginx |
| TaskIQ workers | `--reload` flag | No reload |
| Restart policy | None | `unless-stopped` on all services |
| Health checks | None | All services have health checks |
| SSL | None | TLS 1.2+1.3 |
