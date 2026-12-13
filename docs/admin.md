# Admin Panel

The admin panel is a built-in back office for staff users. It provides a browser UI for registered models with login, list views, search, sorting, pagination, record creation, editing, single and bulk delete, and password management for user models. The interface is schema-driven — forms and navigation are generated from the models you register.

**Files:** `app/admin/`, `app/admin/registry.py`, `app/admin/views.py`, `app/admin/frontend/`

---

## Getting Started

1. Create an admin account:

```bash
docker compose exec app python manage.py createsuperuser
```

This account gets no `EmailAddress` record, so it cannot reset its password by email or be linked to a social login until you add one ([Account linking](auth.md#account-linking)).

2. Open `/admin` in the browser and sign in with a user that has `is_staff=True` or `is_superuser=True`. The login form adapts automatically to `AUTH_USER_MODEL_TYPE` (username or email).

**Who may change what.** A superuser (`is_superuser=True`) can create, change and delete every record and set passwords. A staff user who is not a superuser can view every record, and change only their own user record: not its `is_staff`, `is_superuser` or `is_active`, and not its password (they use `POST /auth/change-password`, which asks for the current one). For them the admin shows other records read-only and hides Add, Delete and the password action. A field you add to `User` is an ordinary field, so staff can change it on their own record: keep a field that grants rights, such as a role, off the `User` model. Give `is_superuser` to anyone who must manage records.

The admin panel works out of the box — no build step needed. The React frontend is pre-built and committed to the repo.

---

## Registering Models

Register models in `app/admin/registry.py`. The simplest option is zero-config registration:

```python
from admin.registry import site
from blog.models import Article

site.register(Article, "Blog")
```

For more control, use a `ModelAdmin` subclass with the `@site.register` decorator:

```python
from admin.registry import ModelAdmin, site
from myapp.models import Article

@site.register(Article)
class ArticleAdmin(ModelAdmin):
    app_name = "Blog"
    list_display = ("id", "title", "status", "created_at")
    search_fields = ("title", "status")
    exclude_fields = {"internal_notes"}
    field_options = {
        "status": ["draft", "published", "archived"],
    }
```

### ModelAdmin options

| Option | Type | Description |
|--------|------|-------------|
| `app_name` | `str` | Sidebar group label |
| `list_display` | `tuple[str, ...]` | Columns shown in the list view. Defaults to the primary key column |
| `search_fields` | `tuple[str, ...]` | Fields searchable from the list view |
| `exclude_fields` | `set[str]` | Fields hidden from the admin entirely |
| `field_options` | `dict[str, list[str]]` | Renders a field as a select dropdown with the given options |

Name a field by its model attribute. For a column whose database name differs
(`kind: Mapped[str] = mapped_column("type", ...)`), the admin field is `kind`;
`exclude_fields` accepts either name.

The admin needs a single-column primary key; registering a model with a
composite key raises `ValueError` at startup.

### Field types

Field widgets are derived from the column type: `integer`, `string`, `boolean`, `decimal`, `datetime`, `email` (any column named `email`), `select`, and `json`.

A SQLAlchemy `JSON` column (also `JSONB`, `JSON().with_variant(JSONB(), "postgresql")`, and a `TypeDecorator` whose `impl` is `JSON`) becomes a `json` field, edited in a JSON code editor on the detail screen. The editor checks that the text is valid JSON before saving; what the JSON must contain is the model's job. Validate it in the model (e.g. a Pydantic model called from a `before_insert`/`before_update` listener): a `ValueError` or Pydantic `ValidationError` raised there is shown on the form. Any JSON value is accepted: an object, a list, a string, a number or a boolean. An empty editor saves `None`, which a column that is not nullable rejects, except on create when the column has a default (see below). In a nullable column SQLAlchemy stores `None` as the JSON value `null`, which `IS NULL` does not match; declare the column `JSON(none_as_null=True)` to store SQL `NULL` instead. A variant replaces the type on its database, so it needs the flag as well: `JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql")`.

JSON values pass through the browser's JavaScript on the way, so two kinds of number change: a float with no fractional part comes back as an integer (`1.0` is saved as `1`), and integers above 2^53 (9007199254740992) lose precision. Saving a record sends every editable JSON field, edited or not. Keep such numbers out of JSON columns edited in the admin, or store them as strings.

An empty field in a nullable column saves `NULL`, on create and on update. Empty means blank text, an empty number field, the `—` option of a select or an empty JSON editor; `""` typed in a JSON editor is a value and is saved. A nullable yes/no field is a `—`/Yes/No select, where `—` saves `NULL`; a yes/no field that is not nullable is a checkbox.

When you create a record, a field left empty gets the column's `default`, whether it is a value (`default=0`) or a callable (`default=dict`, `default=make_slug`), or its `server_default`. On update the default does not apply: in a column that is not nullable, an emptied number or JSON field is refused, and emptied text is saved as `""`. To store `""` rather than `NULL` for empty text, make the column not nullable with `default=""`.

Read-only fields: the primary key, columns with `onupdate`, and NOT NULL columns with a `server_default` but no plain `default=` value (a callable does not count), such as `created_at`. To edit such a column in the admin, give it `default=<value>` as well.

A column typed with a Python `Enum` becomes a `select` automatically, with the enum's member values as its options — you do not need `field_options` for it. Options are sent as text (an `IntEnum` member `2` is the option `"2"`), and the admin saves the member whose value has that text. Setting `field_options` for that column still wins, so you can narrow the choices the admin offers without changing the model; list the members or their values. See [Enum Columns](models.md#enum-columns).

### User model handling

User models (`AbstractBaseUser` subclasses) are handled specially:
- The `password` field is hidden automatically.
- The detail screen shows a password-change action instead.
- Creation uses the model's `create_user()` flow so passwords are hashed correctly.

---

## API Endpoints

The admin API is mounted at `{APP_PREFIX}/admin`. All endpoints except `/admin/config/` require `is_staff` or `is_superuser`. The write endpoints (create, update, delete, bulk delete, set-password) answer 403 `Superuser access required.` to a staff user who is not a superuser, except an update of their own user record that leaves `is_staff`, `is_superuser` and `is_active` unchanged ([Who may change what](#getting-started)).

| Method | Path | Description |
|--------|------|-------------|
| POST | `/admin/login/` | Admin login (verifies staff status) |
| GET | `/admin/config/` | Auth mode config for the login form |
| GET | `/admin/schema/` | Full registry schema (apps, models, fields), and `can_write`: whether this user may write beyond their own record |
| GET | `/admin/{app}/{model}/` | Paginated list with search and sort |
| GET | `/admin/{app}/{model}/{pk}/` | Single record detail |
| POST | `/admin/{app}/{model}/` | Create a record |
| PUT | `/admin/{app}/{model}/{pk}/` | Update a record. Not a partial update: send every required field (a missing one is a 422); optional fields left out keep their value |
| DELETE | `/admin/{app}/{model}/{pk}/` | Delete a record |
| POST | `/admin/{app}/{model}/bulk-delete/` | Bulk delete (max 500). Each record is deleted like a single delete, so delete listeners and ORM cascades run; one refusal deletes nothing |
| POST | `/admin/{app}/{model}/{pk}/set-password/` | Change password (user models only) |

---

## Opting Out

The admin module is self-contained. To remove it:

1. Delete `app/admin/`
2. Remove the admin router from `app/djast/urls.py`

The admin SPA is mounted via `setup_app()` in `admin/__init__.py` and auto-discovered at startup — deleting the directory removes both the API routes and the frontend mount. See [Building an SPA](building_an_spa.md) for details on the pattern.

---

## Extending

Start by extending `ModelAdmin` — most customization is meant to happen through registry configuration. If you need behavior beyond field visibility, search, list columns, or select options, the extension points are:

- **CRUD logic** — `app/admin/utils/crud.py`
- **Schema generation** — `app/admin/utils/registry.py`
- **React frontend** — `app/admin/frontend/`

This keeps simple changes declarative and deeper changes isolated to the admin app.
