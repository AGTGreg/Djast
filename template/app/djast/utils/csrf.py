"""Opt-in double-submit cookie CSRF protection.

CSRF is **not** enforced globally.  Instead, endpoints that need it
explicitly declare ``csrf_protect`` as a FastAPI dependency::

    from djast.utils.csrf import csrf_protect

    @router.post("/my-endpoint", dependencies=[Depends(csrf_protect)])
    async def my_endpoint(request: Request):
        ...

This is the correct pattern for an API framework that authenticates via
Bearer tokens (which are immune to CSRF).  CSRF protection is only
meaningful for endpoints that rely on cookie-based authentication
(e.g., an endpoint your app adds that reads a cookie).

Utility helpers (``generate_csrf_token``, ``set_csrf_cookie``,
``delete_csrf_cookie``) remain available for endpoints that issue or
clear CSRF cookies.

The module also provides ``reject_cross_site``: a FastAPI dependency that
refuses a browser request marked ``Sec-Fetch-Site: cross-site`` unless its
origin is listed in ``CORS_ALLOW_ORIGINS``. The login endpoints use it; see
``docs/security.md``, "Cross-site login requests".
"""
import secrets

from fastapi import Request, HTTPException, status, Response

from djast.settings import settings


def generate_csrf_token() -> str:
    """Generate a cryptographically secure CSRF token."""
    return secrets.token_urlsafe(settings.CSRF_TOKEN_LENGTH)


def set_csrf_cookie(response: Response, token: str) -> None:
    """Set the CSRF token as a readable (non-httponly) cookie."""
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=token,
        httponly=False,
        secure=settings.DEBUG is False,
        samesite="lax",
        path="/",
    )


def delete_csrf_cookie(response: Response) -> None:
    """Delete the CSRF cookie."""
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path="/",
    )


async def csrf_protect(request: Request) -> None:
    """FastAPI dependency that enforces double-submit cookie CSRF validation.

    Use as a per-endpoint dependency on routes that authenticate via cookies::

        @router.post("/my-endpoint", dependencies=[Depends(csrf_protect)])
        async def my_endpoint(...):
            ...

    Validates that the ``X-CSRF-Token`` header matches the ``csrf_token``
    cookie using constant-time comparison.
    """
    cookie_token = request.cookies.get(settings.CSRF_COOKIE_NAME)
    header_token = request.headers.get(settings.CSRF_HEADER_NAME)

    if not cookie_token or not header_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing.",
        )

    if not secrets.compare_digest(cookie_token, header_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token mismatch.",
        )


async def reject_cross_site(request: Request) -> None:
    """FastAPI dependency that refuses a cross-site browser request.

    The browser marks it with ``Sec-Fetch-Site: cross-site``. It passes when
    its ``Origin`` is listed literally in ``CORS_ALLOW_ORIGINS`` ("*" exempts
    nobody). A request without the header (curl, mobile apps), same-origin,
    same-site and "none" pass.
    """
    # ponytail: relies on Fetch Metadata; browsers that do not send it
    # (Safari < 16.4, Firefox < 90, Chrome < 76) are not covered.
    if (
        request.headers.get("sec-fetch-site") == "cross-site"
        and request.headers.get("origin") not in settings.CORS_ALLOW_ORIGINS
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site request refused.",
        )
