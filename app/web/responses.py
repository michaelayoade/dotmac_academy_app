"""Shared web response helpers.

Keeps the htmx-vs-full-page redirect decision in one place so the ~17 routes
that navigate after a POST don't each re-implement (and drift on) it.
"""

# Ported at new-composition genesis (web layer wave).

from __future__ import annotations

from hashlib import sha256
from urllib.parse import quote, unquote, urlsplit
from uuid import uuid4

from fastapi import Response, status
from fastapi.responses import RedirectResponse
from starlette.requests import Request

NOTICE = "academy_notice"


def notice_prefix(request: Request, path: str) -> str:
    session = request.cookies.get("session", "")
    scope = sha256(f"{session}\0{path}".encode()).hexdigest()[:24]
    return f"{NOTICE}_{scope}_"


def notices_for(request: Request) -> dict[str, str]:
    prefix = notice_prefix(request, request.scope.get("path", ""))
    return {key: unquote(value) for key, value in request.cookies.items() if key.startswith(prefix)}


def with_notice(request: Request, response: Response, target: str, message: str) -> Response:
    """One cookie per action, bound to the signed-in session and exact destination."""
    path = urlsplit(target).path
    name = notice_prefix(request, path) + uuid4().hex
    response.set_cookie(
        name,
        quote(message),
        path=path,
        max_age=60,
        httponly=True,
        samesite="lax",
        secure=request.scope.get("scheme") == "https",
    )
    return response


def hx_redirect(
    request: Request,
    target: str,
    *,
    status_code: int = status.HTTP_303_SEE_OTHER,
    message: str | None = None,
    hx_status: int = 200,
) -> Response:
    """Navigate to ``target`` for both htmx and full-page callers.

    htmx callers get an empty ``hx_status`` response carrying an ``HX-Redirect``
    header (htmx performs the client-side navigation); everyone else gets a
    normal ``status_code`` redirect. Callers that must also set a cookie can do
    so on the returned response (e.g. login → ``hx_status=204``).
    """
    if request.headers.get("HX-Request"):
        resp = Response(status_code=hx_status)
        resp.headers["HX-Redirect"] = target
    else:
        resp = RedirectResponse(target, status_code=status_code)
    return with_notice(request, resp, target, message) if message else resp
