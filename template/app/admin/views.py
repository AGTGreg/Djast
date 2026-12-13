"""Admin panel API endpoints.

All endpoints except /admin/config/ and /admin/login/ require admin
authentication (is_staff or is_superuser).  The /admin/login/ endpoint
authenticates the user AND verifies staff status before issuing tokens.

Reads are open to every admin user. Writes need a superuser, except that a
staff user may update their own user record, without changing is_staff,
is_superuser or is_active (``_resolve_entry``).
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from djast.database import get_async_session
from djast.settings import settings
from djast.rate_limit import limiter
from djast.utils.csrf import reject_cross_site
from admin.registry import site
from admin.schemas import (
    AdminChangePasswordRequest,
    AdminConfigResponse,
    BulkDeleteRequest,
    BulkDeleteResponse,
    PaginatedResponse,
    SchemaResponse,
)
from admin.utils.dependencies import get_admin_user
from admin.utils.crud import (
    admin_set_password,
    bulk_delete_records,
    create_record,
    delete_record,
    get_record,
    list_records,
    update_record,
)
from auth.exceptions import PasswordIsWeak
from auth.models import User
from auth.schemas import AccessToken
from auth.utils.auth_backend import authenticate_user, set_refresh_cookie
from auth.forms import LoginForm
from auth import exceptions as auth_exceptions

router = APIRouter()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PRIVILEGE_FLAGS = ("is_staff", "is_superuser", "is_active")


def _resolve_entry(
    app: str,
    model: str,
    writer: User | None = None,
    record_id: str | None = None,
    body: dict[str, Any] | None = None,
):
    """Look up a model entry from the registry or raise 404.

    With ``writer`` the request writes. A superuser may write anything. Any
    other admin user may only update their own user record (``body`` and
    ``record_id`` given), and only with the privilege flags unchanged;
    everything else is a 403, raised before any write.
    """
    entry = site.get_model_entry(app, model)
    if entry is None:
        raise HTTPException(404, "Model not found.")
    if writer is not None and not writer.is_superuser:
        own_update = (
            body is not None
            and entry.model_class is User
            and record_id == str(writer.id)
        )
        if not own_update or any(
            flag in body and body[flag] != getattr(writer, flag)
            for flag in _PRIVILEGE_FLAGS
        ):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "Superuser access required."
            )
    return entry


_DELETE_CONFLICT = "This record is still used by other records."
_FOREIGN_KEY_CODES = {"23503", "SQLITE_CONSTRAINT_FOREIGNKEY"}
_UNIQUE_CODES = {
    "23505", "SQLITE_CONSTRAINT_UNIQUE", "SQLITE_CONSTRAINT_PRIMARYKEY",
}


@contextmanager
def _handle_write_errors(conflict_detail: str | None = None):
    """Shared error handling for create, update and delete operations.

    A refusal (validation error, ValueError from the model, database
    constraint) is a client error with a message, never a 500.
    """
    try:
        yield
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            # Only type, loc and msg: a model_validator's ValueError sits in
            # ctx as an exception object, and input holds the values as given
            # (datetimes, Decimals, a record): neither is always JSON. It also
            # keeps submitted values, such as a password, out of the reply.
            detail=e.errors(
                include_url=False, include_context=False, include_input=False
            ),
        )
    except (PasswordIsWeak, ValueError) as e:
        raise HTTPException(400, str(e))
    except IntegrityError as e:
        if conflict_detail is None:
            # Create and update: name the constraint. asyncpg errors carry
            # the SQLSTATE, sqlite3 errors the extended result code.
            code = getattr(e.orig, "sqlstate", None) or getattr(
                e.orig, "sqlite_errorname", None
            )
            if code in _FOREIGN_KEY_CODES:
                raise HTTPException(
                    400, "A record this one refers to does not exist."
                )
            if code not in _UNIQUE_CODES:
                raise HTTPException(400, "The database refused these values.")
            conflict_detail = "A record with the given values already exists."
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=conflict_detail,
        )


# ---------------------------------------------------------------------------
# Public endpoints
# ---------------------------------------------------------------------------

@router.get("/config/", response_model=AdminConfigResponse)
async def admin_config() -> AdminConfigResponse:
    """Return admin configuration (auth mode). No auth required."""
    return AdminConfigResponse(auth_type=settings.AUTH_USER_MODEL_TYPE)


@router.post(
    "/login/",
    response_model=AccessToken,
    dependencies=[Depends(reject_cross_site)],
)
@limiter.limit(settings.AUTH_RATE_LIMIT_LOGIN)
async def admin_login(
    request: Request,
    response: Response,
    form_data: Annotated[LoginForm, Depends()],
    session: Annotated[AsyncSession, Depends(get_async_session)],
) -> AccessToken:
    """Authenticate and verify admin (is_staff or is_superuser) status.

    Uses the same auth backend as /auth/token but rejects non-admin users
    with 403 after credential validation.  The staff check runs AFTER
    authenticate_user so that non-staff users with wrong passwords still
    get 401 (not 403) and timing is identical for all outcomes.
    """
    try:
        access_token, refresh_token, user = await authenticate_user(
            session=session,
            username=form_data.username,
            password=form_data.password,
        )
    except auth_exceptions.EmailNotVerified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email verification required.",
        )
    except auth_exceptions.AccountLockedOut:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
        )
    except (
        auth_exceptions.UserIsInactive,
        auth_exceptions.UserDoesNotExist,
        auth_exceptions.InvalidCredentials,
    ):
        raise auth_exceptions.credentials_exception()

    # Credentials are valid — now check admin privilege.
    if not (user.is_staff or user.is_superuser):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required.",
        )

    set_refresh_cookie(response, refresh_token)
    return AccessToken(
        access_token=access_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


# ---------------------------------------------------------------------------
# Authenticated endpoints
# ---------------------------------------------------------------------------

@router.get("/schema/", response_model=SchemaResponse)
async def admin_schema(
    admin: Annotated[User, Depends(get_admin_user)],
) -> dict:
    """Return the full registry schema, and whether this user may write."""
    return {**site.get_schema(), "can_write": admin.is_superuser}


@router.get("/{app}/{model}/", response_model=PaginatedResponse)
async def admin_list(
    app: str,
    model: str,
    admin: Annotated[User, Depends(get_admin_user)],
    session: Annotated[AsyncSession, Depends(get_async_session)],
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=500),
    search: str | None = Query(None),
    ordering: str | None = Query(None),
) -> dict:
    """Paginated list of records with search and ordering."""
    entry = _resolve_entry(app, model)
    return await list_records(
        session, entry,
        page=page, page_size=page_size,
        search=search, ordering=ordering,
    )


@router.get("/{app}/{model}/{record_id}/")
async def admin_detail(
    app: str,
    model: str,
    record_id: str,
    admin: Annotated[User, Depends(get_admin_user)],
    session: Annotated[AsyncSession, Depends(get_async_session)],
) -> dict:
    """Single record by primary key."""
    entry = _resolve_entry(app, model)
    result = await get_record(session, entry, record_id)
    if result is None:
        raise HTTPException(404, "Record not found.")
    return result


@router.post("/{app}/{model}/", status_code=status.HTTP_201_CREATED)
async def admin_create(
    app: str,
    model: str,
    body: dict[str, Any],
    admin: Annotated[User, Depends(get_admin_user)],
    session: Annotated[AsyncSession, Depends(get_async_session)],
) -> dict:
    """Create a new record."""
    entry = _resolve_entry(app, model, writer=admin, body=body)
    with _handle_write_errors():
        return await create_record(session, entry, body)


@router.put("/{app}/{model}/{record_id}/")
async def admin_update(
    app: str,
    model: str,
    record_id: str,
    body: dict[str, Any],
    admin: Annotated[User, Depends(get_admin_user)],
    session: Annotated[AsyncSession, Depends(get_async_session)],
) -> dict:
    """Update a record."""
    entry = _resolve_entry(
        app, model, writer=admin, record_id=record_id, body=body,
    )
    with _handle_write_errors():
        result = await update_record(session, entry, record_id, body)
    if result is None:
        raise HTTPException(404, "Record not found.")
    return result


@router.delete(
    "/{app}/{model}/{record_id}/",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def admin_delete(
    app: str,
    model: str,
    record_id: str,
    admin: Annotated[User, Depends(get_admin_user)],
    session: Annotated[AsyncSession, Depends(get_async_session)],
) -> None:
    """Delete a record."""
    entry = _resolve_entry(app, model, writer=admin, record_id=record_id)
    with _handle_write_errors(_DELETE_CONFLICT):
        deleted = await delete_record(session, entry, record_id)
    if not deleted:
        raise HTTPException(404, "Record not found.")


@router.post("/{app}/{model}/bulk-delete/", response_model=BulkDeleteResponse)
async def admin_bulk_delete(
    app: str,
    model: str,
    body: BulkDeleteRequest,
    admin: Annotated[User, Depends(get_admin_user)],
    session: Annotated[AsyncSession, Depends(get_async_session)],
) -> BulkDeleteResponse:
    """Delete multiple records by ids."""
    entry = _resolve_entry(app, model, writer=admin)
    with _handle_write_errors(_DELETE_CONFLICT):
        count = await bulk_delete_records(session, entry, body.ids)
    return BulkDeleteResponse(deleted=count)


@router.post("/{app}/{model}/{record_id}/set-password/")
async def admin_set_password_view(
    app: str,
    model: str,
    record_id: str,
    body: AdminChangePasswordRequest,
    admin: Annotated[User, Depends(get_admin_user)],
    session: Annotated[AsyncSession, Depends(get_async_session)],
) -> dict:
    """Admin password change for AbstractBaseUser models."""
    entry = _resolve_entry(app, model, writer=admin, record_id=record_id)
    if not entry.is_user_model:
        raise HTTPException(404, "Password change not supported for this model.")
    try:
        await admin_set_password(session, entry, record_id, body.new_password)
    except LookupError:
        raise HTTPException(404, "User not found.")
    except PasswordIsWeak as e:
        raise HTTPException(400, str(e))
    return {"message": "Password changed successfully."}
