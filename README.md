# Lanyard

A lightweight, self-hostable **OAuth 2.0-style authentication & RBAC service** built with FastAPI.  
Issues RS256-signed JWT access tokens, rotating refresh tokens with reuse detection, multi-key JWKS rotation, Redis-backed rate limiting, per-app RBAC ownership, audit logging, and an optional built-in Web UI.

---

## Features

| Feature | Detail |
|---|---|
| **RS256 JWT + Multi-Key JWKS** | Asymmetric signing with `kid` headers; all active and retiring public keys served dynamically at `/.well-known/jwks.json` |
| **Refresh Token Rotation & Reuse Detection** | Tokens are grouped into families (`family_id`); replaying a revoked token invalidates the entire family and forces logout |
| **Per-App RBAC Ownership** | App owners assign `role` and `permissions` per `client_id` (`app_user_roles`), falling back to global defaults; claims are embedded in JWTs for stateless verification |
| **Multi-Tenant Client Apps** | Authenticated users register client apps (`client_id`) and manage their own users' access |
| **PostgreSQL + Alembic** | SQLAlchemy ORM backed by PostgreSQL with versioned Alembic migrations (`0001`–`0004`) |
| **Redis-Backed Rate Limiting** | Configurable per-endpoint throttling via `slowapi` (dual IP + email limiting on `/login`) |
| **Audit Logging Middleware** | Logs API requests (`X-Request-ID`, method, path, status, IP, `user_id`, duration) to stdout and PostgreSQL `audit_logs` (excludes `/health`, `/`, and `/static/*`) |
| **Lanyard Admin Access** | Admin users (`is_admin=True`) verified via RS256 Bearer JWTs can inspect stats, manage users, and filter/delete audit logs |
| **Optional Web UI** | Built-in minimalist Web UI (Login, Sign Up, Apps & Per-App RBAC, Admin Dashboard, Filterable Audit Logs) toggled via `UI_ENABLED=true/false` |

---

## Project Structure

```text
lanyard/
├── alembic/
│   ├── env.py
│   └── versions/
│       ├── 0001_initial_schema.py
│       ├── 0002_add_admin_and_audit_logs.py
│       ├── 0003_add_rbac.py
│       └── 0004_add_app_ownership.py
├── app/
│   ├── config.py          # Pydantic-settings (reads .env)
│   ├── database.py        # SQLAlchemy models & session
│   ├── dependencies.py    # get_current_user, require_admin, require_app_owner
│   ├── limiter.py         # SlowAPI + Redis rate limiter & IP/email keys
│   ├── main.py            # App factory, lifespan, CORS, middleware, optional UI mount
│   ├── middleware.py      # HTTP request/audit logging middleware
│   ├── rbac.py            # ROLE_PERMISSIONS mapping + resolve_permissions helper
│   ├── schemas.py         # Pydantic request/response schemas
│   ├── security.py        # JWT, JWKS, Argon2 password, and token helpers
│   ├── routes/
│   │   ├── admin.py       # /admin/stats, /admin/users, /admin/logs (admin only)
│   │   ├── app_admin.py   # /apps/{client_id}/users (app owner or admin)
│   │   ├── apps.py        # /apps (authenticated)
│   │   └── auth.py        # /register, /login, /refresh, /logout
│   └── static/            # Optional minimalist Web UI (enabled when UI_ENABLED=true)
│       ├── api.js
│       ├── app.js
│       ├── index.html
│       └── styles.css
├── scripts/
│   ├── create_admin.py    # Create or promote a Lanyard admin user
│   └── generate_keys.py   # Generate RSA-2048 key pairs by kid
├── tests/
│   ├── conftest.py        # Isolated SQLite + temp RSA keys test fixtures
│   ├── test_admin_and_audit.py
│   ├── test_apps_and_rbac.py
│   ├── test_auth.py
│   └── test_system_and_jwks.py
├── .dockerignore
├── .env.example
├── compose.yaml
├── Dockerfile
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

---

## Quick Start

> Always run commands from the **repository root** (`lanyard/`) so `.env` and `keys/` resolve properly.

### 1. Install dependencies

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Set DATABASE_URL (PostgreSQL) and REDIS_URL in .env
```

### 3. Generate RSA keys

```bash
python scripts/generate_keys.py --kid auth-key-1
```

This writes `keys/auth-key-1.private.pem` (`0600`) and `keys/auth-key-1.public.pem` (all `*.pem` files are gitignored).

### 4. Run database migrations

```bash
alembic upgrade head
```

### 5. (Optional) Create a Lanyard admin user

```bash
python scripts/create_admin.py --email admin@lanyard.dev --password "your-strong-password"
```

### 6. Run the server

```bash
uvicorn app.main:app --reload
# or: fastapi dev app/main.py
```

- **Web UI** (when `UI_ENABLED=true`): <http://localhost:8000>
- **Swagger / OpenAPI Docs**: <http://localhost:8000/docs>

---

## Docker Compose

Lanyard ships with a `Dockerfile` and `compose.yaml` that spin up the API (`web`), PostgreSQL 16 (`db`), and Redis 7 (`redis`) together:

1. Ensure `.env` includes `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `POSTGRES_DB` (plus `UI_ENABLED=true` if you want the Web UI enabled).
2. Generate RSA keys locally (if not already present):
   ```bash
   python scripts/generate_keys.py --kid auth-key-1
   ```
3. Build and start all services:
   ```bash
   docker compose up -d --build
   ```
4. Apply database migrations and (optionally) create an admin user inside the container:
   ```bash
   docker compose exec web alembic upgrade head
   docker compose exec web python scripts/create_admin.py --email admin@lanyard.dev --password "your-strong-password"
   ```

> **Tip:** After editing `.env` or `compose.yaml` (e.g. toggling `UI_ENABLED`), run `docker compose up -d web` to recreate `web` with the updated environment.

---

## Configuration (`.env`)

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `postgresql+psycopg2://...` | PostgreSQL connection string (percent-encode special chars like `@` as `%40`) |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis URL for rate limiting |
| `ISSUER` | `http://localhost:8000` | `iss` claim embedded in JWTs |
| `ACTIVE_KEY_ID` | `auth-key-1` | Key ID (`kid`) used to sign new access tokens |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | Access token TTL in minutes |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token TTL in days |
| `RATE_LIMIT_ENABLED` | `true` | Enable or disable SlowAPI rate limiting |
| `AUDIT_LOG_ENABLED` | `true` | Enable or disable audit logging middleware |
| `UI_ENABLED` | `true` | Serve the built-in Web UI at `/` (`false` for headless API mode) |
| `CORS_ORIGINS` | `["*"]` | Allowed CORS origins for external client apps |

---

## API Reference

### System

| Method | Path | Rate Limit | Description |
|---|---|---|---|
| `GET` | `/health` | Unthrottled | Health check (excluded from DB audit logs) |
| `GET` | `/.well-known/jwks.json` | Unthrottled | RS256 public key set (multi-key JWKS) |

### Auth

| Method | Path | Rate Limit | Auth | Description |
|---|---|---|---|---|
| `POST` | `/register` | `5/minute` | Public | Create a user account (`role="user"`) |
| `POST` | `/login` | `10/minute` (IP + email) | Public | Authenticate -> access + refresh tokens |
| `POST` | `/refresh` | `30/minute` | Public | Rotate refresh token (with reuse detection) |
| `POST` | `/logout` | `20/minute` | Public | Revoke the entire refresh token family |
| `GET` | `/me` | Unthrottled | Bearer JWT | Return authenticated user profile & role claims |

### Applications

| Method | Path | Rate Limit | Auth | Description |
|---|---|---|---|---|
| `GET` | `/apps` | Unthrottled | Bearer JWT | List applications owned by caller (or all if admin) |
| `POST` | `/apps` | `5/minute` | Bearer JWT | Register a client application (caller becomes `owner_id`) |

### App Management (App Owner or Lanyard Admin)

| Method | Path | Description |
|---|---|---|
| `PATCH` | `/apps/{client_id}/users/{user_id}/role` | Assign or update a user's per-app role and extra permissions |
| `DELETE` | `/apps/{client_id}/users/{user_id}/role` | Remove per-app role override (user reverts to global role) |
| `GET` | `/apps/{client_id}/users` | List all per-app role assignments for this app |

### Admin (Bearer JWT with `is_admin=True`)

| Method | Path | Description |
|---|---|---|
| `GET` | `/admin/stats` | High-level counts (users, apps, logs, 4xx/5xx events) |
| `GET` | `/admin/users` | Paginated users list (filterable by `email`) |
| `PATCH` | `/admin/users/{user_id}/role` | Update a user's global default role and extra permissions |
| `GET` | `/admin/logs` | Query paginated `audit_logs` (filterable by `method`, `path`, `status_code`, `user_id`, `client_ip`) |
| `POST` | `/admin/logs/bulk-delete` | Delete selected `audit_logs` rows by ID list |
| `DELETE` | `/admin/logs` | Clear all `audit_logs` rows |

---

## RBAC Claims

Every access token contains `role` and `permissions` claims so downstream client apps can enforce authorization statelessly without calling back to Lanyard.

### JWT payload example

```json
{
  "sub": "3749...",
  "email": "alice@example.com",
  "aud": "my-app",
  "iss": "http://localhost:8000",
  "is_admin": false,
  "role": "moderator",
  "permissions": ["profile:read", "content:moderate", "content:flag"],
  "iat": 1234567890,
  "exp": 1234568790
}
```

### Built-in roles

| Role | Base permissions |
|---|---|
| `user` | `profile:read` |
| `moderator` | `profile:read`, `content:moderate` |
| `admin` | `*` |

When a user logs into or refreshes tokens for a `client_id`, Lanyard checks `app_user_roles` for `(client_id, user_id)` first. If a per-app assignment exists, it is used; otherwise Lanyard falls back to the user's global `users.role` and `users.permissions`. Extra per-user permissions are merged on top of the role's base set.

### Verifying tokens in client apps

Client apps fetch `/.well-known/jwks.json` to get the public key set and verify the RS256 signature using standard JWT/JWKS libraries (`PyJWT`, `python-jose`, `jose` / `jsonwebtoken` in Node, etc.).

---

## Key Rotation (Multi-Key JWKS)

1. Generate a new key pair:
   ```bash
   python scripts/generate_keys.py --kid auth-key-2
   ```
2. Update `ACTIVE_KEY_ID=auth-key-2` in `.env` and reload the server. New tokens are signed with `auth-key-2`, while `/.well-known/jwks.json` serves both `auth-key-1` and `auth-key-2`.
3. Once all tokens signed with `auth-key-1` have expired (15 minutes by default), remove `keys/auth-key-1.private.pem` and `keys/auth-key-1.public.pem`.

---

## Token Flow & Reuse Detection

```text
Client                        Lanyard
  |  POST /login              |
  | ------------------------> |  new family_id created
  |  { access_token, RT-1 }   |
  | <------------------------ |
  |                           |
  |  POST /refresh (RT-1)     |
  | ------------------------> |  RT-1 revoked, RT-2 issued (same family_id)
  |  { access_token, RT-2 }   |
  | <------------------------ |
  |                           |
  |  POST /refresh (RT-1)     |  [Replayed revoked token]
  | ------------------------> |  Entire family_id revoked -> 401
  |  401 Security alert       |  (RT-2 is now also invalid)
  | <------------------------ |
```

---

## Running Tests

The test suite uses an isolated in-memory SQLite database and temporary RSA keys, so it runs without needing PostgreSQL or Redis running:

```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

---

## Security Notes

- Passwords require **8–128 characters** with at least one letter and one digit (blocking weak passwords and Argon2 CPU-DoS payloads on `/register` and `/login`).
- Refresh tokens are stored **hashed** (SHA-256); raw tokens never touch the database.
- Access tokens expire in **15 minutes** by default; adjust via `ACCESS_TOKEN_EXPIRE_MINUTES`.
- `POST /register` always creates `role="user"` with `is_admin=False`. Per-app roles are managed by app owners via `PATCH /apps/{client_id}/users/{user_id}/role`, and Lanyard admins are created only via `scripts/create_admin.py`.
