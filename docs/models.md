# Models

This document covers the ORM layer: how to define models, query data, generate Pydantic schemas, and manage sessions.

**Files:** `app/djast/db/models.py`, `app/djast/database.py`, `app/djast/settings.py`

---

## Defining a Model

Inherit from `models.Model` to get an auto-generated table name, an integer `id` primary key, async attributes, a Django-style manager, and Pydantic schema generation.

```python
from sqlalchemy import String, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from djast.db import models


class Author(models.Model, models.TimestampMixin):
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)

    posts: Mapped[list["Post"]] = relationship(back_populates="author", cascade="all, delete-orphan")


class Post(models.Model, models.TimestampMixin):
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str | None] = mapped_column(Text, default=None)
    author_id: Mapped[int] = mapped_column(ForeignKey("myapp_author.id"), nullable=False)

    author: Mapped["Author"] = relationship(back_populates="posts")
```

`cascade="all, delete-orphan"` deletes an author's posts with the author. Without it, SQLAlchemy sets their `author_id` to `NULL`, which a NOT NULL column refuses.

### What `models.Model` gives you

| Feature | Description |
|---------|-------------|
| Auto table name | Derived from app + class name in snake_case (e.g., `myapp_author` for `Author` in `myapp/models.py` or in `myapp/models/author.py`) |
| Integer PK | `id` column, primary key, indexed |
| Async attributes | `AsyncAttrs` — you can `await` lazy-loaded relationships |
| Manager | `Model.objects(session)` for Django-style queries |
| Instance methods | `save()`, `update()`, `delete()` |
| Schema generation | `Model.get_schema()` to auto-generate Pydantic models |

**Where models live.** An app keeps its models in `models.py`, or in a `models/` package whose `__init__.py` imports its submodules (`from .author import *`). `makemigrations` imports every app's models first and stops with `Cannot import <app>.models: ...` if one fails, so a migration is never built from part of them. `migrate` stops the same way when `migrations/env.py` calls `import_app_models()`, as it does in projects whose `migrations/` was created by this version of Djast.

### TimestampMixin

Add `models.TimestampMixin` to any model that needs `created_at` and `updated_at` columns. Both are timezone-aware and `updated_at` updates automatically on changes.

SQLite stores no time zone, so on SQLite these columns come back naive. Attach
the zone before comparing with `djast.utils.timezone.now()`:
`value.replace(tzinfo=ZoneInfo(settings.TIME_ZONE))`.

```python
class Post(models.Model, models.TimestampMixin):
    ...
```

### Using `Base` directly

If you don't want the automatic `id` primary key (e.g., for composite keys or UUIDs), inherit from `models.Base` instead. You still get the auto table name and async attributes, but you define your own primary key.

**Constraint names.** `Base.metadata` names unnamed unique, foreign-key and primary-key constraints the way PostgreSQL does (`<table>_<column>_key`, `<table>_<column>_fkey`, `<table>_pkey`), so a migration can add one on SQLite and drop it on downgrade. A name you give a constraint is kept. Check constraints are not named for you: give a `CheckConstraint` a `name=`.

---

## Querying with the Manager

Call `Model.objects(session)` to get a manager bound to your session. All methods are async.

In an endpoint, the session comes from the `get_async_session` dependency, as in the examples below. In a script, a test or a background task, open one with `async_session_factory()` instead ([Sessions](#sessions)).

### Query methods

```python
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from djast.database import get_async_session
from myapp.models import Author, Post

router = APIRouter()


@router.get("/authors/summary")
async def authors_summary(session: AsyncSession = Depends(get_async_session)):
    # Get all rows
    authors = await Author.objects(session).all()

    # Get the row matching a unique field (or fields): None if not found.
    # If several match you get one of them; use filter() for those.
    author = await Author.objects(session).get(id=1)
    author = await Author.objects(session).get(email="jane@example.com")

    # Filter — returns a list of matching rows
    posts = await Post.objects(session).filter(author_id=1)

    # First row or None
    author = await Author.objects(session).first()

    # Count rows (optionally with filters)
    total = await Author.objects(session).count()
    by_author = await Post.objects(session).count(author_id=1)

    # Check if a row exists
    exists = await Author.objects(session).exists(email="jane@example.com")

    return {"authors": total, "posts_by_author_1": by_author, "jane_exists": exists}
```

### Mutation methods

All mutation methods flush to the database but do **not** commit. When used inside a FastAPI endpoint with `get_async_session`, the session commits automatically when the endpoint returns. For scripts or tests, call `await session.commit()` manually ([Sessions](#sessions)).

```python
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from djast.database import get_async_session
from myapp.models import Author, Post

router = APIRouter()


@router.post("/authors/import")
async def import_authors(session: AsyncSession = Depends(get_async_session)):
    # Create a new row
    author = await Author.objects(session).create(name="Jane", email="jane@example.com")

    # Get or create — returns (instance, created_bool)
    author, created = await Author.objects(session).get_or_create(
        email="jane@example.com",
        defaults={"name": "Jane"}
    )

    # Update or create — updates if exists, creates if not.
    # Look up by fields that identify one row. With several matches,
    # update_or_create updates one of them.
    author, created = await Author.objects(session).update_or_create(
        email="jane@example.com",
        defaults={"name": "Jane Doe"}
    )

    # Bulk create — pass model instances, not dicts
    authors = [Author(name=f"Author {i}", email=f"a{i}@example.com") for i in range(10)]
    await Author.objects(session).bulk_create(authors, refresh=True)

    # Delete all matching rows in one SQL DELETE — returns the count of deleted rows.
    # No delete listeners or ORM cascades run; delete records one by one for those.
    deleted = await Post.objects(session).delete_all(author_id=1)

    # No commit() here: get_async_session commits when the endpoint returns,
    # and rolls back everything above if the endpoint raises.
    return {"deleted_posts": deleted}
```

`get_or_create` and `update_or_create` handle race conditions using savepoints. If another transaction creates the same row concurrently, the savepoint rolls back (not the full transaction) and the existing row is returned.

The session events `after_commit` and `after_rollback` also fire when a savepoint ends, not only when the whole transaction does. A listener that should act only on the real commit (send a mail, clear a cache) checks `session.in_nested_transaction()`: it is `True` at a savepoint and `False` at the real commit.

### Instance methods

```python
# Imports and router as in the query example above.

@router.post("/posts/demo")
async def post_demo(session: AsyncSession = Depends(get_async_session)):
    # Save an instance (add + flush + refresh)
    post = Post(title="Hello", author_id=1)
    await post.save(session)

    # Update specific fields
    await post.update(session, title="Updated Title")

    # Delete
    await post.delete(session)
```

---

## Generating Pydantic Schemas

`get_schema()` inspects your model's columns and generates a Pydantic `BaseModel` at runtime. This avoids duplicating field definitions between SQLAlchemy and Pydantic.

```python
# Full schema (all columns)
AuthorRead = Author.get_schema()

# Exclude fields (e.g., for creation where id is auto-generated)
AuthorCreate = Author.get_schema(exclude={"id", "created_at", "updated_at"})

# Every field optional, for a PATCH body
AuthorUpdate = Author.get_schema(exclude={"id", "created_at", "updated_at"}, partial=True)
```

The generated schema:
- Maps SQLAlchemy column types to Python types
- Makes nullable columns `Optional` with a default of `None`
- Adds `max_length` constraints for string columns
- Uses `from_attributes=True` so you can pass ORM instances directly to FastAPI responses
- With `partial=True`, makes every field optional while a NOT NULL column still refuses `null`; dump it with `model_dump(exclude_unset=True)` so an update touches only the fields sent

When `get_schema()` doesn't fit your use case (custom validation, nested schemas, computed fields), write a regular Pydantic schema instead.

---

## Sessions

### In FastAPI endpoints

Use `get_async_session` as a dependency. It gives the endpoint an `AsyncSession`, commits when the endpoint returns, and rolls back if it raises.

Views never commit, with two documented exceptions: a write that must survive an error response (`refresh_access_token` commits before it raises on token reuse), and a commit just before `.kiq()` when the task reads what the view wrote ([Taskiq](taskiq.md#calling-tasks-from-views)). Framework functions that commit mid-request: `refresh_access_token`, and `authenticate_user`, which commits its user lookup before the password hash (both in `auth/utils/auth_backend.py`).

A write followed by a raise is rolled back with everything else, so code that must keep a write while answering with an error (revoking a user's tokens when a replayed refresh token is detected, for example) calls `await session.commit()` before it raises.

Call `authenticate_user` with a session built with `expire_on_commit=False` (`async_session_factory` is), with nothing pending that you may want rolled back, and not inside `async with session.begin()`.

The commit happens before the response is sent, so a client that gets "201 Created" can read the new row at once. Every `Depends(get_async_session)` in one request, including the one inside `get_current_user`, gets the same session.

By the time the response starts, the session has been committed and closed, and anything written to it afterwards is never committed. Code that runs later (a `BackgroundTasks` function, a `StreamingResponse` body, the teardown of your own `yield` dependency) opens its own session with `async with async_session_factory() as session:` (from `djast.database`) and commits it itself. So does an endpoint that itself uses `yield` to stream JSON lines or server-sent events: its whole body runs after the commit.

```python
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from djast.database import get_async_session
from myapp.models import Author

router = APIRouter()

@router.post("/authors")
async def create_author(
    data: AuthorCreate,
    session: AsyncSession = Depends(get_async_session)
):
    return await Author.objects(session).create(**data.model_dump())
```

### In scripts or tests

Use `async_session_factory` directly. You are responsible for committing.

```python
from djast.database import async_session_factory

async with async_session_factory() as session:
    author = await Author.objects(session).create(name="Jane", email="jane@example.com")
    await session.commit()
```

---

## Using SQLAlchemy directly

The manager covers common operations. For complex queries (joins, subqueries, aggregations), use SQLAlchemy directly — you're never locked in.

```python
from sqlalchemy import select

# Custom query
stmt = select(Post).where(Post.author_id == 1).order_by(Post.created_at.desc())
result = await session.scalars(stmt)
posts = result.all()

# Get by primary key
author = await session.get(Author, 1)
```

---

## Database Configuration

The database engine is configured in `djast/settings.py` via the `DATABASES` setting, read from environment variables. **A generated project ships with PostgreSQL configured in `dev.env`** — the same engine production runs, so you develop against the database you deploy on.

The settings defaults fall back to a local SQLite file, which is what you get if no environment is loaded at all. To use SQLite deliberately, set `DB_ENGINE="sqlite"` in `dev.env`. To point at a different PostgreSQL:

```bash
DB_ENGINE=postgresql
DB_HOST=localhost
DB_PORT=5432
DB_NAME=mydb
DB_USER=myuser
DB_PASSWORD=mypassword
DB_POOL_SIZE=20       # connections each process keeps open
DB_MAX_OVERFLOW=10    # extra connections each process may open at peak
```

The engine is built once at startup in `djast/database.py`. SQLite uses `aiosqlite`, PostgreSQL uses `asyncpg`. Both are fully async.

On SQLite the app and the tests enforce foreign keys, `ON DELETE CASCADE`
included, as PostgreSQL does. Migrations run with them off: Alembic rebuilds a
SQLite table by dropping it, which would otherwise cascade-delete its child
rows.

Set `DB_ECHO=1` to print every SQL statement to stdout; it is off by default, in dev too. With `DEBUG` off, SQLAlchemy leaves the bound values out of its echo output and out of the message of a failed statement (`hide_parameters`); with `DEBUG` on, it shows them to help debugging. This covers only SQLAlchemy's own listing of the values: the database driver's error text can still quote one (asyncpg does for a value it cannot convert), so do not count on it to keep secrets out of the logs.

---

## Enum Columns

SQLAlchemy has two defaults here that surprise people coming from Django's `choices`. Both are worth knowing before you write the migration.

```python
import enum
from sqlalchemy import Enum

class Role(enum.StrEnum):
    CLIENT = "client"
    ADMIN = "admin"

class Membership(models.Model):
    __tablename__ = "orgs_membership"

    role: Mapped[Role] = mapped_column(
        Enum(
            Role,
            native_enum=False,
            length=16,
            create_constraint=True,                        # 1
            values_callable=lambda c: [m.value for m in c],  # 2
        ),
        default=Role.CLIENT,
    )
```

1. **`create_constraint` defaults to `False`** (since SQLAlchemy 1.4). Without it the column is a plain `VARCHAR` with **no** CHECK constraint — `makemigrations` reports success and the generated migration looks right. Verify with `SELECT conname FROM pg_constraint WHERE conrelid = 'orgs_membership'::regclass;` if you care.

2. **SQLAlchemy persists enum member *names*, not values.** A `StrEnum` whose values are lowercase stores `'CLIENT'`, not `'client'`. Anything reading the column outside the ORM — a report, an export, a raw query — will expect the values. `values_callable` fixes that.

The admin panel reads the enum directly: an `Enum` column renders as a select with the member values as options, no `field_options` needed. See [Admin Panel](admin.md).
