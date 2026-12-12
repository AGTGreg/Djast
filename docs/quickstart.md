# Djast Quickstart

Build a simple blog API with Posts and Authors in 10 minutes.

---

## 1. Setup

Djast is a [Copier](https://copier.readthedocs.io/) template: you generate a
project from it, you don't clone it.

Reusing a folder name you ran before? Run `docker compose down -v` in it before the
first `up`: it deletes that folder's dev database, whose volume keeps the old password.

```bash
pip install copier
copier copy --trust gh:AGTGreg/Djast blog   # asks for the project name
cd blog
docker compose up --build
```

API is live at `http://localhost:8001/api/v1`. Docs at `/docs`: `dev.env` sets `API_DOCS_ENABLED=1`; without it the docs are off.

---

## 2. Create an App

Open another terminal in the project folder and create a new app:

```bash
docker compose exec app python manage.py startapp myapp
```

Every `manage.py` and `pytest` command in this guide runs in the app container
this way: the app's Python lives there, not on your machine.

This creates `app/myapp/` (the file paths below are relative to `app/`):

```
myapp/
├── __init__.py
├── models.py       # SQLAlchemy models
├── schemas.py      # Pydantic schemas
├── views.py        # FastAPI routes
├── tasks.py        # TaskIQ async tasks
├── tests/
│   ├── __init__.py
│   └── test_views.py
└── utils/
    └── __init__.py
```

---

## 3. Register the Router

Edit `djast/urls.py`:

```python
from fastapi import APIRouter

from auth.views import router as auth_router
from admin.views import router as admin_router
from myapp.views import router as myapp_router  # Add this

api_router = APIRouter()

api_router.include_router(auth_router, prefix="/auth", tags=["auth"])
api_router.include_router(admin_router, prefix="/admin", tags=["admin"])
api_router.include_router(myapp_router, prefix="/myapp", tags=["myapp"])  # Add this
```

---

## 4. Create Models

Edit `myapp/models.py`:

```python
from sqlalchemy import String, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from djast.db import models


class Author(models.Model):
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)

    posts: Mapped[list["Post"]] = relationship(back_populates="author", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Author {self.name}>"


class Post(models.Model):
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    content: Mapped[str | None] = mapped_column(Text, default=None)
    author_id: Mapped[int] = mapped_column(ForeignKey("myapp_author.id"), nullable=False)

    author: Mapped["Author"] = relationship(back_populates="posts")

    def __repr__(self) -> str:
        return f"<Post {self.title}>"
```

`cascade="all, delete-orphan"` deletes an author's posts with the author. Without it, SQLAlchemy sets their `author_id` to `NULL`, which the column refuses.

**Note:** Djast auto-generates table names as `{app}_{model}` (e.g., `myapp_author`, `myapp_post`). No `__tablename__` needed. It also adds an id field. You can override these if you want.

---

## 5. Run Migrations

```bash
docker compose exec app python manage.py makemigrations
```

The first `makemigrations` creates `migrations/`, `alembic.ini` and a migration in `migrations/versions/` for every model, Djast's auth tables included.
**Always inspect the generated migrations before running them.** Open the new file in `migrations/versions/` and review it.

Apply the migrations:
```bash
docker compose exec app python manage.py migrate
```

**Commit `migrations/` and `alembic.ini`.** A production deploy runs `migrate`
and never `makemigrations`, so the migration history has to travel with the
code. They are tracked by default in a generated project — do not add them to
`.gitignore` or `.dockerignore`.

### Rename Detection

Let's rename `content` to `body` in the `Post` table. In `myapp/models.py`:

```python
body: Mapped[str | None] = mapped_column(Text, default=None)  # was: content
```

Run migrations again:

```bash
docker compose exec app python manage.py makemigrations
```

Djast detects the rename and asks:

```
Did you rename column 'content' to 'body' in table 'myapp_post'? [y/N]:
```

Type `y`. Makemigrations will generate a rename operation instead of dropping the column and losing data.

```bash
docker compose exec app python manage.py migrate
```

---

## 6. Interactive Shell

```bash
docker compose exec app python manage.py shell
```

Session and models are auto-imported. Create some data:

```python
# Create an author
author = await myapp.Author.objects(session).create(name="Jane", email="jane@example.com")
await session.commit()

# Create posts
post1 = await myapp.Post.objects(session).create(title="Hello World", body="My first post", author_id=author.id)
post2 = await myapp.Post.objects(session).create(title="Second Post", body="More content", author_id=author.id)
await session.commit()
```

### Query with Manager (Django-style)

```python
# Get all authors
await myapp.Author.objects(session).all()

# Get a single record by any field(s)
await myapp.Author.objects(session).get(id=1)
await myapp.Author.objects(session).get(email="jane@example.com")

# Filter (returns multiple records)
await myapp.Post.objects(session).filter(author_id=1)

# Count
await myapp.Post.objects(session).count()
```

### You can always use SQLAlchemy directly

You're never locked in. Use raw SQLAlchemy anytime:

```python
from sqlalchemy import select

# Get all authors
result = await session.scalars(select(myapp.Author))
result.all()

# Get by primary key
author = await session.get(myapp.Author, 1)
```

Exit shell: `exit()` or Ctrl+D.

---

## 7. Create Schemas

Edit `myapp/schemas.py`:

```python
from .models import Author, Post

# Author schemas
AuthorCreate = Author.get_schema(exclude={"id"})
AuthorRead = Author.get_schema()
AuthorUpdate = Author.get_schema(exclude={"id"}, partial=True)

# Post schemas
PostCreate = Post.get_schema(exclude={"id"})
PostRead = Post.get_schema()
PostUpdate = Post.get_schema(exclude={"id", "author_id"}, partial=True)
```

`get_schema()` introspects your SQLAlchemy model and generates a Pydantic schema automatically. No duplication.
`partial=True` makes every field optional, for PATCH; a NOT NULL column still refuses `null`. Dump it with `model_dump(exclude_unset=True)`, as the views below do, so only the fields sent are updated.

---

## 8. Create Views

Edit `myapp/views.py`:

```python
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from djast.database import get_async_session
from .models import Author, Post
from .schemas import (
    AuthorCreate, AuthorRead, AuthorUpdate,
    PostCreate, PostRead, PostUpdate
)

router = APIRouter()


# ─── Authors ─────────────────────────────────────────────────────────────────

@router.post("/authors", response_model=AuthorRead, status_code=status.HTTP_201_CREATED)
async def create_author(
    payload: AuthorCreate,
    session: AsyncSession = Depends(get_async_session)
):
    return await Author.objects(session).create(**payload.model_dump())


@router.get("/authors", response_model=list[AuthorRead])
async def list_authors(session: AsyncSession = Depends(get_async_session)):
    return await Author.objects(session).all()


@router.get("/authors/{author_id}", response_model=AuthorRead)
async def get_author(author_id: int, session: AsyncSession = Depends(get_async_session)):
    author = await Author.objects(session).get(id=author_id)
    if not author:
        raise HTTPException(status_code=404, detail="Author not found")
    return author


@router.patch("/authors/{author_id}", response_model=AuthorRead)
async def update_author(
    author_id: int,
    payload: AuthorUpdate,
    session: AsyncSession = Depends(get_async_session)
):
    author = await Author.objects(session).get(id=author_id)
    if not author:
        raise HTTPException(status_code=404, detail="Author not found")
    await author.update(session, **payload.model_dump(exclude_unset=True))
    return author


@router.delete("/authors/{author_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_author(author_id: int, session: AsyncSession = Depends(get_async_session)):
    author = await Author.objects(session).get(id=author_id)
    if not author:
        raise HTTPException(status_code=404, detail="Author not found")
    await author.delete(session)


# ─── Posts ───────────────────────────────────────────────────────────────────

@router.post("/posts", response_model=PostRead, status_code=status.HTTP_201_CREATED)
async def create_post(
    payload: PostCreate,
    session: AsyncSession = Depends(get_async_session)
):
    # Verify author exists
    author = await Author.objects(session).get(id=payload.author_id)
    if not author:
        raise HTTPException(status_code=400, detail="Author not found")
    return await Post.objects(session).create(**payload.model_dump())


@router.get("/posts", response_model=list[PostRead])
async def list_posts(session: AsyncSession = Depends(get_async_session)):
    return await Post.objects(session).all()


@router.get("/posts/{post_id}", response_model=PostRead)
async def get_post(post_id: int, session: AsyncSession = Depends(get_async_session)):
    post = await Post.objects(session).get(id=post_id)
    if not post:
        raise HTTPException(status_code=404, detail="Post not found")
    return post


@router.patch("/posts/{post_id}", response_model=PostRead)
async def update_post(
    post_id: int,
    payload: PostUpdate,
    session: AsyncSession = Depends(get_async_session)
):
    post = await Post.objects(session).get(id=post_id)
    if not post:
        raise HTTPException(status_code=404, detail="Post not found")
    await post.update(session, **payload.model_dump(exclude_unset=True))
    return post


@router.delete("/posts/{post_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_post(post_id: int, session: AsyncSession = Depends(get_async_session)):
    post = await Post.objects(session).get(id=post_id)
    if not post:
        raise HTTPException(status_code=404, detail="Post not found")
    await post.delete(session)
```

---

## 9. Test It

The server auto-reloads. Open `http://localhost:8001/docs` and test your endpoints.

---

## 10. Write a Test

Tests live in `<app>/tests/`. `asyncio_mode` is `auto`, so `async def test_*`
needs no decorator. The `auth_client` fixture gives you an app, an HTTP client
and a database session, and builds the schema from your models automatically:

```python
# myapp/tests/test_views.py
from auth.tests.helpers import signup_and_login

from myapp.models import Author, Post


async def test_list_posts(auth_client):
    client, mode, session = auth_client
    _user_id, token = await signup_and_login(client, mode)

    author = await Author.objects(session).create(name="Jane", email="jane@example.com")
    await Post.objects(session).create(title="hello", body="world", author_id=author.id)

    resp = await client.get(
        "/api/v1/myapp/posts",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert [p["title"] for p in resp.json()] == ["hello"]
```

Run it:

```bash
docker compose exec app python -m pytest myapp/tests -q
```

Two things to know before you write many tests:

- **`AUTH_USER_MODEL_TYPE` is fixed per pytest process.** Run the suite once per
  mode (`docker compose exec -e AUTH_USER_MODEL_TYPE=email app python -m pytest`), and use the `auth_mode`
  fixture to skip tests that only make sense in one.
- **The default test database is in-memory SQLite.** Run against PostgreSQL with
  `TEST_DATABASE_URL` before trusting a schema change.

Full reference: [Testing](testing.md).

---

## Summary

| Command | What it does |
|---------|--------------|
| `docker compose exec app python manage.py startapp <name>` | Create a new app |
| `docker compose exec app python manage.py makemigrations` | Generate migrations |
| `docker compose exec app python manage.py migrate` | Apply migrations |
| `docker compose exec app python manage.py shell` | IPython shell |
| `docker compose exec app python manage.py createsuperuser` | Create an admin user |
| `docker compose exec app python -m pytest` | Run the test suite |

**Key features:**
- `models.Model` gives you auto table names, `id` PK, `.objects()` manager, and `.get_schema()`
- Use `.objects(session)` for Django-style queries or raw SQLAlchemy—your choice
- `get_schema()` generates Pydantic models from SQLAlchemy models

That's it. Build something.
